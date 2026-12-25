package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"testing"

	"github.com/moov-io/iso8583"
)

// Инициализируем тихий логгер для тестов, чтобы fileLogger не падал с nil pointer
func initTestLogger() {
	if fileLogger == nil {
		fileLogger = log.New(io.Discard, "", 0)
	}
}

// 1. Тест разбора позиционного поля DE 63 (an4 + n16 + ans3)
func TestParseAndPackField63(t *testing.T) {
	raw := "00011234567890123456ABC"
	parsed, err := parseField63(raw)
	if err != nil {
		t.Fatalf("ожидался успешный разбор DE 63, получена ошибка: %v", err)
	}

	if parsed.SF1 != "0001" || parsed.SF2 != "1234567890123456" || parsed.SF3 != "ABC" {
		t.Errorf("неверные подполя: %+v", parsed)
	}

	if packed := parsed.Pack(); packed != raw {
		t.Errorf("ожидалось %q после упаковки, получено %q", raw, packed)
	}

	// Проверка ошибки при слишком коротком поле
	if _, err := parseField63("SHORT"); err == nil {
		t.Error("ожидалась ошибка для короткого DE 63, но err == nil")
	}
}

// 2. Тест разбора позиционного поля DE 61 (19 байт)
func TestParseField61(t *testing.T) {
	raw := "0100100001234567890"
	f61, err := parseField61(raw)
	if err != nil {
		t.Fatalf("ошибка разбора DE 61: %v", err)
	}

	if f61.SF01 != "0" || f61.SF02 != "1" || f61.SF05 != "1" || f61.SF10 != "1234567890" {
		t.Errorf("некорректный разбор подполей DE 61: %+v", f61)
	}
}

// 3. Тест парсера и логгера элементов ПЛ-048 (^ ASCII и % BIN с HEX-длиной)
func TestLogDE48Elements(t *testing.T) {
	// ^0103ABC (ASCII len 3) + %A202DEAD (BIN len 2)
	raw48 := append([]byte("^0103ABC%A202"), 0xDE, 0xAD)

	var buf bytes.Buffer
	logDE48Elements(&buf, raw48)
	out := buf.String()

	if !bytes.Contains([]byte(out), []byte("DE 048.01 : ABC")) {
		t.Errorf("в логе не найден ASCII-элемент 01:\n%s", out)
	}
	if !bytes.Contains([]byte(out), []byte("DE 048.A2 : DEAD")) {
		t.Errorf("в логе не найден BIN-элемент A2:\n%s", out)
	}
}

// 4. Тест правил маршрутизации (по сумме, точному PAN и БИН-маске)
func TestMatchRule(t *testing.T) {
	cfg = Config{
		DefaultResponseCode: "00",
		Rules: []ResponseRule{
			{Name: "Insufficient funds", Amount: "000000005100", ResponseCode: "51"},
			{Name: "BIN block", PAN: "220099*", ResponseCode: "14"},
			{Name: "No reason to decline", Amount: "000000000000", ResponseCode: "85"},
		},
	}

	// Совпадение по сумме
	r1 := matchRule("2200123456789012", "000000005100")
	if r1 == nil || r1.ResponseCode != "51" {
		t.Errorf("ожидалось правило со срабатыванием RC=51, получено: %+v", r1)
	}

	// Совпадение по БИН-префиксу
	r2 := matchRule("2200991122334455", "000000001000")
	if r2 == nil || r2.ResponseCode != "14" {
		t.Errorf("ожидалось правило со срабатыванием RC=14, получено: %+v", r2)
	}

	// Нет совпадений
	if r3 := matchRule("2200123456789012", "000000001000"); r3 != nil {
		t.Errorf("ожидалось nil, получено: %+v", r3)
	}

	// no reason to decline
	r4 := matchRule("2200001122334000", "000000000000")
	if r4 == nil || r4.ResponseCode != "85" {
		t.Errorf("ожидалось правило со срабатыванием RC=85, получено: %+v", r4)
	}
}

// 5. Интеграционный тест обмена 0100 -> 0110 через in-memory соединение net.Pipe
func TestHandleConnection_AuthFlow(t *testing.T) {
	initTestLogger()
	cfg = Config{
		DefaultResponseCode: "00",
		ResponseDelayMs:     0,
		MaskPAN:             true,
	}

	spec := getNSPKSpec()
	acquirerConn, issuerConn := net.Pipe()
	defer acquirerConn.Close()

	// Запускаем обработчик симулятора на одном конце трубы
	go handleConnection(issuerConn, spec, false)

	// Формируем запрос 0100 от лица эквайера
	req := iso8583.NewMessage(spec)
	req.MTI("0100")
	req.Field(2, "2200123456789012")
	req.Field(3, "000000")
	req.Field(4, "000000010000")
	req.Field(11, "123456")
	req.Field(49, "643")

	packedReq, err := req.Pack()
	if err != nil {
		t.Fatalf("ошибка упаковки запроса 0100: %v", err)
	}

	header := make([]byte, 2)
	binary.BigEndian.PutUint16(header, uint16(len(packedReq)))
	if _, err := acquirerConn.Write(append(header, packedReq...)); err != nil {
		t.Fatalf("ошибка отправки запроса: %v", err)
	}

	// Читаем ответ 0110 от симулятора
	respHeader := make([]byte, 2)
	if _, err := io.ReadFull(acquirerConn, respHeader); err != nil {
		t.Fatalf("ошибка чтения заголовка ответа: %v", err)
	}
	respLen := binary.BigEndian.Uint16(respHeader)

	respPayload := make([]byte, respLen)
	if _, err := io.ReadFull(acquirerConn, respPayload); err != nil {
		t.Fatalf("ошибка чтения тела ответа: %v", err)
	}

	resp := iso8583.NewMessage(spec)
	if err := resp.Unpack(respPayload); err != nil {
		t.Fatalf("ошибка распаковки ответа 0110: %v", err)
	}

	mti, _ := resp.GetMTI()
	rc, _ := resp.GetString(39)
	stan, _ := resp.GetString(11)
	authCode, _ := resp.GetString(38)

	if mti != "0110" || rc != "00" || stan != "123456" || len(authCode) != 6 {
		t.Errorf("неожиданный ответ эмитента: MTI=%s, RC=%s, STAN=%s, AuthCode=%s", mti, rc, stan, authCode)
	}
}

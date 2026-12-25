package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moov-io/iso8583"
	"github.com/moov-io/iso8583/encoding"
	"github.com/moov-io/iso8583/field"
	"github.com/moov-io/iso8583/prefix"
)

var (
	fileLogger *log.Logger
	writeMu    sync.Mutex // Защита от одновременной записи в сокет
	trnCounter = 0
	cfg        Config
)

type ResponseRule struct {
	Name         string `json:"name"`
	PAN          string `json:"pan,omitempty"`           // Точный PAN или префикс со звездочкой, напр. "220012*"
	Amount       string `json:"amount,omitempty"`        // Сумма из DE 4 (12 цифр, напр. "000000005100")
	ResponseCode string `json:"response_code,omitempty"` // Код ответа для DE 39 (напр. "51", "05")
	DelayMs      int    `json:"delay_ms,omitempty"`      // Переопределение задержки ответа в мс
	DropResponse bool   `json:"drop_response,omitempty"` // Если true — ответ не отправляется (имитация таймаута)
}

type Config struct {
	Mode                 string         `json:"mode"`        // "client" или "server"
	ListenAddr           string         `json:"listen_addr"` // Адрес прослушивания в режиме "server", напр. ":8583"
	TargetAddr           string         `json:"target_addr"` // Адрес удаленного узла в режиме "client"
	ReconnectIntervalSec int            `json:"reconnect_interval_sec"`
	ResponseDelayMs      int            `json:"response_delay_ms"`
	LogFile              string         `json:"log_file"`
	SendSignOn           bool           `json:"send_sign_on"`
	ForwardingInstID     string         `json:"forwarding_inst_id"`
	DefaultResponseCode  string         `json:"default_response_code"`
	MaskPAN              bool           `json:"mask_pan"`
	Rules                []ResponseRule `json:"rules"`
}

func loadConfig(path string) error {
	// Значения по умолчанию
	cfg = Config{
		Mode:                 "server",
		ListenAddr:           ":8583",
		TargetAddr:           "127.0.0.1:8583",
		ReconnectIntervalSec: 5,
		ResponseDelayMs:      200,
		LogFile:              "iso8583_traffic.log",
		SendSignOn:           true,
		ForwardingInstID:     "400001",
		DefaultResponseCode:  "00",
		MaskPAN:              true,
		Rules: []ResponseRule{
			{
				Name:         "Отказ: недостаточно средств на сумму 51.00 руб",
				Amount:       "000000005100",
				ResponseCode: "51",
			},
			{
				Name:         "Отказ по конкретной тестовой карте",
				PAN:          "2200120000000005",
				ResponseCode: "05",
			},
			{
				Name:         "Отказ по БИН-диапазону (все карты на 220099...)",
				PAN:          "220099*",
				ResponseCode: "14",
			},
			{
				Name:         "Имитация таймаута (молчание эмитента) на сумму 99.99 руб",
				Amount:       "000000009999",
				DropResponse: true,
			},
			{
				Name:         "Медленный ответ (3 секунды) на сумму 30.00 руб",
				Amount:       "000000003000",
				ResponseCode: "00",
				DelayMs:      300,
			},
		},
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Если файла нет — создаем его автоматически с дефолтными настройками
			defaultBytes, _ := json.MarshalIndent(cfg, "", "  ")
			_ = os.WriteFile(path, defaultBytes, 0644)
			return nil
		}
		return err
	}

	return json.Unmarshal(data, &cfg)
}

type Field63Data struct {
	SF1 string // an 4
	SF2 string // n 16
	SF3 string // ans 3
}

type Field61Data struct {
	SF01 string // [0:1]   an1
	SF02 string // [1:2]   n1
	SF03 string // [2:3]   n1
	SF04 string // [3:4]   n1
	SF05 string // [4:5]   n1
	SF06 string // [5:6]   an1
	SF07 string // [6:7]   n1
	SF08 string // [7:8]   n1
	SF09 string // [8:9]   n1
	SF10 string // [9:19]  ans10
}

func parseField61(raw string) (Field61Data, error) {
	if len(raw) < 19 {
		return Field61Data{}, fmt.Errorf("некорректная длина DE 61: %d (ожидалось минимум 19)", len(raw))
	}
	return Field61Data{
		SF01: raw[0:1],
		SF02: raw[1:2],
		SF03: raw[2:3],
		SF04: raw[3:4],
		SF05: raw[4:5],
		SF06: raw[5:6],
		SF07: raw[6:7],
		SF08: raw[7:8],
		SF09: raw[8:9],
		SF10: raw[9:19],
	}, nil
}

func logDE61Subfields(buf *bytes.Buffer, raw61 string) {
	f61, err := parseField61(raw61)
	if err != nil {
		buf.WriteString(fmt.Sprintf("  DE 061 [RAW]: %s (%v)\n", raw61, err))
		return
	}

	buf.WriteString(fmt.Sprintf("  DE 061.01 : %s\n", f61.SF01))
	buf.WriteString(fmt.Sprintf("  DE 061.02 : %s\n", f61.SF02))
	buf.WriteString(fmt.Sprintf("  DE 061.03 : %s\n", f61.SF03))
	buf.WriteString(fmt.Sprintf("  DE 061.04 : %s\n", f61.SF04))
	buf.WriteString(fmt.Sprintf("  DE 061.05 : %s\n", f61.SF05))
	buf.WriteString(fmt.Sprintf("  DE 061.06 : %s\n", f61.SF06))
	buf.WriteString(fmt.Sprintf("  DE 061.07 : %s\n", f61.SF07))
	buf.WriteString(fmt.Sprintf("  DE 061.08 : %s\n", f61.SF08))
	buf.WriteString(fmt.Sprintf("  DE 061.09 : %s\n", f61.SF09))
	buf.WriteString(fmt.Sprintf("  DE 061.10 : %s\n", f61.SF10))
}

func parseField63(raw string) (Field63Data, error) {
	if len(raw) < 23 {
		return Field63Data{}, fmt.Errorf("некорректная длина DE 63: %d (ожидалось минимум 23)", len(raw))
	}
	return Field63Data{
		SF1: raw[0:4],
		SF2: raw[4:20],
		SF3: raw[20:23],
	}, nil
}

func (f Field63Data) Pack() string {
	// Гарантируем точные длины: SF1 (4 символа), SF2 (16 цифр), SF3 (3 символа)
	return fmt.Sprintf("%-4.4s%016.16s%-3.3s", f.SF1, f.SF2, f.SF3)
}

func initLogger(filename string) (*os.File, error) {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}
	multiWriter := io.MultiWriter(os.Stdout, file)
	fileLogger = log.New(multiWriter, "", log.Ldate|log.Ltime|log.Lmicroseconds)
	return file, nil
}

/*
	func logCompositeField(buf *bytes.Buffer, msg *iso8583.Message, fieldNum int) {
		f := msg.GetField(fieldNum)
		if f == nil {
			return
		}

		subValues := make(map[string]string)

		// 1. Собираем явно описанные в спецификации субполя
		if comp, ok := f.(*field.Composite); ok {
			for tag, subField := range comp.GetSubfields() {
				if str, err := subField.String(); err == nil && str != "" {
					subValues[tag] = str
				}
			}
		}

		// 2. Собираем все остальные субполя (которые распарсились через StoreUnknownTLVTags)
		prefixStr := fmt.Sprintf("%d.", fieldNum)
		for path, unknownField := range iso8583.UnknownTags(msg) {
			if len(path) > len(prefixStr) && path[:len(prefixStr)] == prefixStr {
				tag := path[len(prefixStr):]
				if str, err := unknownField.String(); err == nil {
					subValues[tag] = str
				}
			}
		}

		// 3. Сортируем теги и выводим в лог
		tags := make([]string, 0, len(subValues))
		for tag := range subValues {
			tags = append(tags, tag)
		}
		sort.Strings(tags)

		for _, tag := range tags {
			buf.WriteString(fmt.Sprintf("  DE %03d.%s: %s\n", fieldNum, tag, subValues[tag]))
		}
	}
*/
func logDE48Elements(buf *bytes.Buffer, rawDE48 []byte) {
	pos := 0
	total := len(rawDE48)

	for pos < total {
		// Минимальная длина заголовка элемента: 1 (СС) + 2 (ИД) + 2 (ДЛ) = 5 байт
		if pos+5 > total {
			buf.WriteString(fmt.Sprintf("  DE 048 [PARSE ERROR]: неполный заголовок на смещении %d, остаток HEX: %X\n", pos, rawDE48[pos:]))
			break
		}

		sep := rawDE48[pos]                      // Позиция 1: '^' (0x5E) или '%' (0x25)
		elemID := string(rawDE48[pos+1 : pos+3]) // Позиции 2-3: ИД (01..ZZ)
		lenHex := string(rawDE48[pos+3 : pos+5]) // Позиции 4-5: ДЛ в HEX (01..FF)

		dataLen64, err := strconv.ParseInt(lenHex, 16, 32)
		if err != nil || dataLen64 <= 0 {
			buf.WriteString(fmt.Sprintf("  DE 048 [PARSE ERROR]: некорректная длина '%s' для элемента '%s' на смещении %d\n", lenHex, elemID, pos))
			break
		}
		dataLen := int(dataLen64)

		dataStart := pos + 5
		dataEnd := dataStart + dataLen
		if dataEnd > total {
			buf.WriteString(fmt.Sprintf("  DE 048 [PARSE ERROR]: выход за границу поля для элемента '%s' (ожидалось %d байт, доступно %d)\n", elemID, dataLen, total-dataStart))
			break
		}

		data := rawDE48[dataStart:dataEnd]

		switch sep {
		case '^': // 0x5E — ASCII данные
			buf.WriteString(fmt.Sprintf("  DE 048.%s : %s\n", elemID, string(data)))
		case '%': // 0x25 — Бинарные данные (выводим в HEX)
			buf.WriteString(fmt.Sprintf("  DE 048.%s : %X\n", elemID, data))
		default:
			buf.WriteString(fmt.Sprintf("  DE 048.%s [? 0x%02X,  len=%d]: %X\n", elemID, sep, dataLen, data))
		}

		pos = dataEnd
	}
}

func logISOMessage(direction, remoteAddr string, rawWithHeader []byte, msg *iso8583.Message) {
	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("\n=== [%s] %s | Total Bytes: %d ===\n", direction, remoteAddr, len(rawWithHeader)))
	buf.WriteString(fmt.Sprintf("RAW HEX: %s\n", hex.EncodeToString(rawWithHeader)))

	if msg != nil {
		mti, _ := msg.GetMTI()
		buf.WriteString(fmt.Sprintf("  MTI : %s\n", mti))

		fields := msg.GetFields()
		keys := make([]int, 0, len(fields))
		for k := range fields {
			if k == 0 || k == 1 {
				continue
			}
			keys = append(keys, k)
		}
		sort.Ints(keys)

		for _, k := range keys {
			if k == 52 || k == 55 {
				if b, err := msg.GetBytes(k); err == nil {
					buf.WriteString(fmt.Sprintf("  DE %03d: %s\n", k, stringsToUpperHex(b)))
				}
				continue
			}
			if k == 63 {
				if raw63, err := msg.GetString(63); err == nil {
					if f63, err := parseField63(raw63); err == nil {
						buf.WriteString(fmt.Sprintf("  DE 063.1: %s\n", f63.SF1))
						buf.WriteString(fmt.Sprintf("  DE 063.2: %s\n", f63.SF2))
						buf.WriteString(fmt.Sprintf("  DE 063.3: %s\n", f63.SF3))
					} else {
						buf.WriteString(fmt.Sprintf("  DE 063: %s\n", raw63))
					}
				}
				continue
			}
			if k == 48 {
				if raw48, err := msg.GetBytes(48); err == nil && len(raw48) > 0 {
					logDE48Elements(&buf, raw48)
				}
				continue
			}
			if k == 61 {
				if raw61, err := msg.GetString(61); err == nil {
					logDE61Subfields(&buf, raw61)
				}
				continue
			}
			if val, err := msg.GetString(k); err == nil {
				if cfg.MaskPAN && k == 2 && len(val) > 10 {
					val = val[:6] + "******" + val[len(val)-4:]
				}

				buf.WriteString(fmt.Sprintf("  DE %03d: %s\n", k, val))
			}
		}
	}
	buf.WriteString("====================================================\n")
	fileLogger.Print(buf.String())
}

func stringsToUpperHex(b []byte) string {
	return fmt.Sprintf("%X", b)
}

func getNSPKSpec() *iso8583.MessageSpec {
	return &iso8583.MessageSpec{
		Name: "NSPK MIR ISO8583",
		Fields: map[int]field.Field{
			0:  field.NewString(&field.Spec{Length: 4, Description: "MTI", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			1:  field.NewBitmap(&field.Spec{Description: "Bitmap", Enc: encoding.Binary, Pref: prefix.Binary.Fixed}),
			2:  field.NewString(&field.Spec{Length: 19, Description: "PAN", Enc: encoding.ASCII, Pref: prefix.ASCII.LL}),
			3:  field.NewString(&field.Spec{Length: 6, Description: "Processing Code", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			4:  field.NewString(&field.Spec{Length: 12, Description: "Amount", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			7:  field.NewString(&field.Spec{Length: 10, Description: "Transmission DateTime", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			11: field.NewString(&field.Spec{Length: 6, Description: "STAN", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			12: field.NewString(&field.Spec{Length: 6, Description: "Local Time", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			13: field.NewString(&field.Spec{Length: 4, Description: "Local Date", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			14: field.NewString(&field.Spec{Length: 4, Description: "Expiration Date", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			18: field.NewString(&field.Spec{Length: 4, Description: "MCC", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			22: field.NewString(&field.Spec{Length: 3, Description: "POS Entry Mode", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			25: field.NewString(&field.Spec{Length: 2, Description: "POS Condition Code", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			32: field.NewString(&field.Spec{Length: 11, Description: "Acquiring Inst ID", Enc: encoding.ASCII, Pref: prefix.ASCII.LL}),
			33: field.NewString(&field.Spec{Length: 11, Description: "Forwarding Inst ID", Enc: encoding.ASCII, Pref: prefix.ASCII.LL}),
			35: field.NewString(&field.Spec{Length: 37, Description: "Track 2 Data", Enc: encoding.ASCII, Pref: prefix.ASCII.LL}),
			37: field.NewString(&field.Spec{Length: 12, Description: "RRN", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			38: field.NewString(&field.Spec{Length: 6, Description: "Auth ID Response", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			39: field.NewString(&field.Spec{Length: 2, Description: "Response Code", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			41: field.NewString(&field.Spec{Length: 8, Description: "Terminal ID", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			42: field.NewString(&field.Spec{Length: 15, Description: "Card Acceptor ID", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			43: field.NewString(&field.Spec{Length: 40, Description: "Acceptor Name/Loc", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			48: field.NewString(&field.Spec{Length: 999, Description: "NSPK Additional Data", Enc: encoding.ASCII, Pref: prefix.ASCII.LLL}),
			49: field.NewString(&field.Spec{Length: 3, Description: "Currency Code", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			52: field.NewBinary(&field.Spec{Length: 8, Description: "PIN Data", Enc: encoding.Binary, Pref: prefix.Binary.Fixed}),
			54: field.NewString(&field.Spec{Length: 120, Description: "Additional Amounts", Enc: encoding.ASCII, Pref: prefix.ASCII.LLL}),
			55: field.NewBinary(&field.Spec{Length: 255, Description: "EMV ICC Data", Enc: encoding.Binary, Pref: prefix.ASCII.LLL}),
			61: field.NewString(&field.Spec{Length: 26, Description: "POS Data", Enc: encoding.ASCII, Pref: prefix.ASCII.LLL}),
			62: field.NewString(&field.Spec{Length: 999, Description: "NSPK Service Data", Enc: encoding.ASCII, Pref: prefix.ASCII.LLL}),
			63: field.NewString(&field.Spec{
				Length:      999,
				Description: "NSPK Private / Network Data (Positional)",
				Enc:         encoding.ASCII,
				Pref:        prefix.ASCII.LLL,
			}),
			70:  field.NewString(&field.Spec{Length: 3, Description: "Network Mgmt Code", Enc: encoding.ASCII, Pref: prefix.ASCII.Fixed}),
			128: field.NewBinary(&field.Spec{Length: 8, Description: "MAC", Enc: encoding.Binary, Pref: prefix.Binary.Fixed}),
		},
	}
}

func handleConnection(conn net.Conn, spec *iso8583.MessageSpec, sendInitialSignOn bool) {
	defer conn.Close()
	remoteAddr := conn.RemoteAddr().String()
	var writeMu sync.Mutex // Локальный мьютекс для конкретного TCP-соединения

	if sendInitialSignOn {
		if err := sendSignOn(conn, &writeMu, spec); err != nil {
			fileLogger.Printf("[%s] Ошибка отправки Sign-on: %v", remoteAddr, err)
			return
		}
	}

	for {
		header := make([]byte, 2)
		if _, err := io.ReadFull(conn, header); err != nil {
			if err != io.EOF {
				fileLogger.Printf("[%s] Ошибка чтения заголовка: %v", remoteAddr, err)
			} else {
				fileLogger.Printf("[%s] Соединение закрыто удаленной стороной", remoteAddr)
			}
			return
		}
		msgLen := binary.BigEndian.Uint16(header)

		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			fileLogger.Printf("[%s] Ошибка чтения тела сообщения: %v", remoteAddr, err)
			return
		}

		fullRequest := append(header, payload...)
		msg := iso8583.NewMessage(spec)
		if err := msg.Unpack(payload); err != nil {
			fileLogger.Printf("[%s] Ошибка парсинга ISO8583: %v | RAW HEX: %s", remoteAddr, err, hex.EncodeToString(fullRequest))
			continue
		}

		logISOMessage("INCOMING", remoteAddr, fullRequest, msg)

		mti, _ := msg.GetMTI()
		if mti == "0810" {
			fileLogger.Printf("[%s] Получено подтверждение сети 0810", remoteAddr)
			continue
		}

		go func(incomingMsg *iso8583.Message) {
			resp, delay, dropped := buildIssuerResponse(incomingMsg, spec)
			if dropped {
				fileLogger.Printf("[%s] Ответ не отправлен по правилу (имитация таймаута)", remoteAddr)
				return
			}
			if resp == nil {
				return
			}

			if delay > 0 {
				time.Sleep(delay)
			}

			if err := sendMessage(conn, &writeMu, resp, "OUTGOING"); err != nil {
				fileLogger.Printf("[%s] Ошибка отправки ответа: %v", remoteAddr, err)
			}
		}(msg)
	}
}

func runServerMode(spec *iso8583.MessageSpec) {
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		fileLogger.Fatalf("Ошибка запуска TCP-сервера на %s: %v", cfg.ListenAddr, err)
	}
	defer listener.Close()
	fileLogger.Printf("Симулятор эмитента НСПК запущен в режиме СЕРВЕРА на %s | Задержка ответа: %d мс", cfg.ListenAddr, cfg.ResponseDelayMs)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fileLogger.Printf("Ошибка входящего подключения: %v", err)
			continue
		}
		fileLogger.Printf("Новое подключение 	: %s", conn.RemoteAddr())
		go handleConnection(conn, spec, false)
	}
}

func runClientMode(spec *iso8583.MessageSpec) {
	reconnectInterval := time.Duration(cfg.ReconnectIntervalSec) * time.Second
	fileLogger.Printf("Симулятор эмитента НСПК запущен в режиме КЛИЕНТА -> %s | Задержка ответа: %d мс", cfg.TargetAddr, cfg.ResponseDelayMs)

	for {
		conn, err := net.DialTimeout("tcp", cfg.TargetAddr, 10*time.Second)
		if err != nil {
			fileLogger.Printf("Не удалось подключиться к %s: %v. Повтор через %v...", cfg.TargetAddr, err, reconnectInterval)
			time.Sleep(reconnectInterval)
			continue
		}

		fileLogger.Printf("Успешное подключение к %s", cfg.TargetAddr)
		handleConnection(conn, spec, cfg.SendSignOn)

		fileLogger.Printf("Соединение с %s потеряно. Переподключение через %v...", cfg.TargetAddr, reconnectInterval)
		time.Sleep(reconnectInterval)
	}
}

func printBanner() {
	banner := `
====================================================
  _   _  ____  ____  _  __ ____  _
 | \ | |/ ___||  _ \| |/ // ___|(_)_ __ ___
 |  \| |\___ \| |_) | ' / \___ \| | '_ ` + "`" + ` _ \
 | |\  | ___) |  __/| . \  ___) | | | | | | |
 |_| \_||____/|_|   |_|\_\|____/|_|_| |_| |_|

  ISO 8583 Issuer Host Simulator (NSPK)
  eshkin-pen
====================================================`
	fileLogger.Println(banner)
}

func main() {

	configPath := flag.String("config", "config.json", "Путь к файлу конфигурации")
	flag.Parse()

	if err := loadConfig(*configPath); err != nil {
		log.Fatalf("Ошибка загрузки конфига %s: %v", *configPath, err)
	}
	logFile, err := initLogger(cfg.LogFile)
	if err != nil {
		log.Fatalf("Не удалось создать файл логов: %v", err)
	}
	defer logFile.Close()

	printBanner()

	spec := getNSPKSpec()

	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))

	switch mode {
	case "server":
		runServerMode(spec)
	case "client", "":
		runClientMode(spec)
	default:
		fileLogger.Fatalf("Неизвестный режим работы в конфиге: %q (ожидается 'client' или 'server')", cfg.Mode)
	}

}

func sendSignOn(conn net.Conn, mu *sync.Mutex, spec *iso8583.MessageSpec) error {
	msg := iso8583.NewMessage(spec)
	msg.MTI("0800")

	now := time.Now().UTC()
	msg.Field(7, now.Format("0102150405"))
	msg.Field(11, fmt.Sprintf("%06d", now.UnixNano()%1000000))
	if cfg.ForwardingInstID != "" {
		msg.Field(33, cfg.ForwardingInstID)
	}
	msg.Field(70, "001") // 001 = Sign-on
	return sendMessage(conn, mu, msg, "OUTGOING (Sign-On)")
}

func matchRule(pan, amount string) *ResponseRule {
	// Нормализуем сумму из запроса до 12 символов с ведущими нулями (если она пришла короче)
	normAmount := amount
	if len(amount) > 0 && len(amount) < 12 {
		normAmount = fmt.Sprintf("%012s", amount)
	}

	for i := range cfg.Rules {
		r := &cfg.Rules[i]

		// Проверяем условие по PAN (если задано в правиле)

		if r.PAN != "" {
			if strings.HasSuffix(r.PAN, "*") {
				prefix := strings.TrimSuffix(r.PAN, "*")
				if !strings.HasPrefix(pan, prefix) {
					continue
				}
			} else if pan != r.PAN {
				continue
			}
		}

		// Проверяем условие по сумме (если задано в правиле)
		if r.Amount != "" {
			ruleAmount := r.Amount
			if len(ruleAmount) < 12 {
				ruleAmount = fmt.Sprintf("%012s", ruleAmount)
			}
			if normAmount != ruleAmount {
				continue
			}
		}

		// Если правило не пустое (хотя бы одно условие было указано) — возвращаем его
		if r.PAN != "" || r.Amount != "" {
			return r
		}
	}
	return nil
}

func sendMessage(conn net.Conn, mu *sync.Mutex, msg *iso8583.Message, logDirection string) error {
	packed, err := msg.Pack()
	if err != nil {
		return err
	}

	header := make([]byte, 2)
	binary.BigEndian.PutUint16(header, uint16(len(packed)))
	fullPacket := append(header, packed...)

	mu.Lock()
	_, err = conn.Write(fullPacket)
	mu.Unlock()

	if err != nil {
		return err
	}

	logISOMessage(logDirection, conn.RemoteAddr().String(), fullPacket, msg)
	return nil
}

func buildIssuerResponse(req *iso8583.Message, spec *iso8583.MessageSpec) (*iso8583.Message, time.Duration, bool) {
	resp := iso8583.NewMessage(spec)
	mti, _ := req.GetMTI()

	switch mti {
	case "0100":
		resp.MTI("0110")
	case "0200": // В НСПК часто используется 0200 (Financial Request)
		resp.MTI("0210")
	case "0400", "0420":
		resp.MTI("0410")
	case "0800":
		resp.MTI("0810")
	default:
		fileLogger.Printf("Неподдерживаемый MTI для НСПК: %s", mti)
		return nil, 0, false
	}

	// Эхо-поля для НСПК (включая DE 12, 13, 32, 42, 62, 70)
	echoFields := []int{2, 3, 4, 7, 11, 12, 13, 32, 33, 37, 41, 42, 49, 62, 63, 70}
	for _, f := range echoFields {
		if val, err := req.GetString(f); err == nil && val != "" {
			resp.Field(f, val)
		}
	}

	responseCode := cfg.DefaultResponseCode
	delay := time.Duration(cfg.ResponseDelayMs) * time.Millisecond

	if mti == "0100" || mti == "0200" {
		pan, _ := req.GetString(2)
		amount, _ := req.GetString(4)
		if rule := matchRule(pan, amount); rule != nil {
			fileLogger.Printf("[RULE MATCHED] Сработало правило: %q (RC=%s, Drop=%v)", rule.Name, rule.ResponseCode, rule.DropResponse)

			if rule.DropResponse {
				return nil, 0, true // Имитируем таймаут: не отправляем ответ
			}
			if rule.ResponseCode != "" {
				responseCode = rule.ResponseCode
			}
			if rule.DelayMs != 0 {
				delay = time.Duration(rule.DelayMs) * time.Millisecond
			}
		}
		resp.Field(39, responseCode)

		authCode := fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
		resp.Field(38, authCode)

		raw63, err := req.GetString(63)
		f63, parseErr := parseField63(raw63)
		if err != nil || parseErr != nil {
			t := time.Now()
			trnCounter++
			f63 = Field63Data{
				SF1: "0001",
				SF2: fmt.Sprintf("%d%03d%02d%016d", t.Year()%10, t.YearDay(), trnCounter%99, t.UnixNano()%1e10), // n 16
				SF3: "MCP",
			}
		}
		resp.Field(63, f63.Pack())

		// Заглушка ARPC (тег 91) для чиповых операций Мир (DE 55)
		if emvReq, err := req.GetBytes(55); err == nil && len(emvReq) > 0 {
			arpcStub := []byte{0x91, 0x0A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x30, 0x30}
			resp.Field(55, string(arpcStub))
		}
	} else if mti == "0800" {
		if cfg.ForwardingInstID != "" {
			if val33, err := req.GetString(33); err != nil || val33 == "" {
				resp.Field(33, cfg.ForwardingInstID)
			}
		}
		resp.Field(39, responseCode)

	} else {
		resp.Field(39, responseCode)
	}

	return resp, delay, false
}

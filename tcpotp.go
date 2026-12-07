/*
GoGet
GoFmt
GoBuildNull
*/

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	SP  = " "
	TAB = "\t"
	NL  = "\n"
	CR  = "\r"

	OtpListPathDef = "otp.list.text"
	OtpLogPathDef  = "otp.log.text"

	// TODO "2006:0102:1504"
	TimestampLayout = "2006.0102.1504"

	MaxPasswordLength  = 100
	AskPasswordTimeout = 2 * time.Second

	OtpPipeLifetimeDef = 1 * time.Hour
	TcpTimeoutDef      = 60 * time.Second

	NewPasswordCharSet  = "0123456789abcdedfghjkmnpqrstvwxyz"
	NewPasswordLength   = 40
	NewPasswordListSize = 12

	TgApiUrlDef = "https://api.telegram.org"

	Usage = `
creates tcp pipe for an ip address after a valid otp sent to the socket.
usage: tcpotp acceptAddr dialAddr
example: tcpotp :9022 127.1:22
example: tcpotp :5432 10.0.0.1:5432
env vars (default value in square brackets):
	TcpTimeout [60s] - timeout for tcp connections and between dials
	OtpPipeLifetime [1h] - lifetime of a pipe after a successful otp validation
	OtpListPath [` + OtpListPathDef + `] - path to otp list file
	OtpLogPath [` + OtpLogPathDef + `] - path to otp usage log file
	TgToken - telegram api token
	TgLogChatIds - list of chat ids to log auth events (example [123,-321])
	TgBossChatIds - list of chat ids to send new passwords to (example [456])
	TgLogPrefix - prefix for every auth event log
	TgLogSuffix - suffix for every auth event log
	NoAuthAddrs - list of ipv4/ipv6 addresses, space-separated (example [127.0.0.1 ::1 10.0.0.1])
`
)

var (
	DEBUG bool
	
	TcpTimeout time.Duration
	
	OtpListPath string
	OtpLogPath string
	OtpPipeLifetime time.Duration
	
	TgApiUrl = TgApiUrlDef
	TgToken string
	TgLogChatIds []int
	TgBossChatIds []int
	TgLogPrefix string
	TgLogSuffix string
	TgParseMode = ""
	TgDisableNotification = true
	
	NoAuthAddrs []string
	
	EF = fmt.Errorf
	F = fmt.Sprintf
	pout = fmt.Print
	exit = os.Exit
	args = os.Args[1:]
)

func AtonString(text string) string {
	text = strings.ReplaceAll(text, "[", "[[")
	text = strings.ReplaceAll(text, "]", "[]")
	text = strings.ReplaceAll(text, CR, "[\\r")
	text = strings.ReplaceAll(text, NL, "[\\n")
	return text
}

func perr(msg string) {
	if strings.HasPrefix(msg, "DEBUG ") && !DEBUG { return }
	tnow := time.Now().Local()
	ts := F(
		"<%03d:%02d%02d:%02d%02d>",
		tnow.Year()%1000, tnow.Month(), tnow.Day(),
		tnow.Hour(), tnow.Minute(),
	)
	if TgToken!="" { msg = strings.ReplaceAll(msg, TgToken, "[TgToken]") }
	fmt.Fprint(os.Stderr, ts+SP+msg+NL)
}

func tglog(msgtext string, chatids []int) error {
	perr(msgtext)
	type TgSendMessageRequest struct {
		ChatId int64 `json:"chat_id"`
		Text string `json:"text"`
		ParseMode string `json:"parse_mode,omitempty"`
		DisableNotification bool `json:"disable_notification"`
	}
	type TgSendMessageResponse struct {
		OK bool `json:"ok"`
		Description string `json:"description"`
		Result struct {
			MessageId int64 `json:"message_id"`
		} `json:"result"`
	}
	msgtext = TgLogPrefix + msgtext + TgLogSuffix
	for _, chatid := range chatids {
		smreq := TgSendMessageRequest{
			ChatId: int64(chatid),
			Text: msgtext,
			ParseMode: TgParseMode,
			DisableNotification: TgDisableNotification,
		}
		smreqjs, err := json.Marshal(smreq)
		if err!=nil {
			return EF("json marshal %v", err)
		}
		smreqjsBuffer := bytes.NewBuffer(smreqjs)
		var resp *http.Response
		tgapiurl := F(TgApiUrl+"/bot%s/sendMessage", TgToken)
		resp, err = http.Post(
			tgapiurl,
			"application/json",
			smreqjsBuffer,
		)
		if err!=nil {
			return EF("http post url [%s] data [%s] %v", tgapiurl, smreqjs, err)
		}
		var smresp TgSendMessageResponse
		err = json.NewDecoder(resp.Body).Decode(&smresp)
		if err!=nil {
			return EF("tg api reponse json decode %v", err)
		}
		if !smresp.OK {
			return EF("tg api response url [%s] data [%s] not ok %+v", tgapiurl, smreqjs, smresp)
		}
	}
	return nil
}

func getRemoteAddr(conn *net.Conn) string {
	addr := (*conn).RemoteAddr().String()
	if li := strings.LastIndex(addr, ":"); li != -1 {
		addr = addr[:li]
	}
	return addr
}

func newpass() string {
	var password strings.Builder
	for range NewPasswordLength {
		random := rand.Intn(len(NewPasswordCharSet))
		password.WriteString(string(NewPasswordCharSet[random]))
	}
	return password.String()
}

type OtpRecord struct {
	Password string
	Addr string
	Expire time.Time
}

func getOtpLog() ([]OtpRecord, error) {
	var OtpLog []OtpRecord
	var OtpLogLines []string
	if OtpLogBytes, err := ioutil.ReadFile(OtpLogPath); err != nil {
		if ! os.IsNotExist(err) {
			return nil, err
		}
		return nil, nil
	} else {
		OtpLogLines = strings.Split(string(OtpLogBytes), NL)
	}
	for _, otprecord := range OtpLogLines {
		if strings.TrimSpace(otprecord) == "" {
			continue
		}
		rr := strings.Split(otprecord, TAB)
		if len(rr) != 3 {
			perr(F("otp log record invalid [%s]", otprecord))
			continue
		}
		password, addr, expires := rr[0], rr[1], rr[2]
		if exptime, err := time.Parse(TimestampLayout, expires); err != nil {
			perr(F("otp log record invalid expiration time [%s]", expires))
			continue
		} else {
			OtpLog = append(OtpLog, OtpRecord{password, addr, exptime})
		}
	}
	return OtpLog, nil
}

func getOtpList() ([]string, error) {
	var OtpList []string
	if OtpListBytes, err := ioutil.ReadFile(OtpListPath); err!=nil {
		if ! os.IsNotExist(err) {
			return nil, err
		}
	} else {
		OtpListLines := strings.Split(string(OtpListBytes), NL)
		for _, s := range OtpListLines {
			if s = strings.TrimSpace(s); s!="" && !strings.HasPrefix(s, "#") {
				OtpList = append(OtpList, s)
			}
		}
	}
	return OtpList, nil
}

func getNumValidOtp() (int, error) {
	var err error
	var otplist, validotplist []string
	if otplist, err = getOtpList(); err!=nil {
		return 0, err
	}
	if otplog, err := getOtpLog(); err!=nil {
		return 0, err
	} else {
		for _, p := range otplist {
			valid := true
			for _, r := range otplog {
				if p == r.Password {
					valid = false
					break
				}
			}
			if valid {
				validotplist = append(validotplist, p)
			}
		}
	}
	return len(validotplist), nil
}

func checkNumValidOtp() {
	numvalidotp, err := getNumValidOtp()
	if err!=nil {
		perr(F("ERROR getNumValidOtp %v", err))
		exit(1)
	}
	perr(F("count of valid one-time passwords available <%d>", numvalidotp))
	if numvalidotp==0 {
		err := genNewOtp()
		if err!=nil {
			perr(F("ERROR genNewOtp %v", err))
			exit(1)
		}
	}
}

func genNewOtp() error {
	var pp []string
	for range NewPasswordListSize {
		p := newpass()
		pp = append(pp, p)
	}
	pps := NL + strings.Join(pp, NL) + NL

	f, err := os.OpenFile(OtpListPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err!=nil {
		return err
	}
	if _, err := f.Write([]byte(pps)); err != nil {
		f.Sync()
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	tgmsg := F(
		"no valid one-time passwords left."+NL+
			"more one-time passwords:"+NL+
			"%s",
		pps,
	)
	if err = tglog(tgmsg, TgBossChatIds); err != nil {
		return EF("tglog %v", err)
	}
	perr(F("sent more one-time passwords to %+v", TgBossChatIds))

	return nil
}

func isValidInConn(conn *net.Conn) bool {
	remoteAddr := getRemoteAddr(conn)
	perr(F("remote [%s]", remoteAddr))
	for _, naa := range NoAuthAddrs {
		if remoteAddr == naa {
			perr(F("remote [%s] NO AUTH", remoteAddr))
			return true
		}
	}
	OtpLog, err := getOtpLog()
	if err!=nil {
		perr(F("ERROR get otp log %v", err))
		return false
	}
	for _, r := range OtpLog {
		if time.Now().After(r.Expire) { continue }
		if remoteAddr == r.Addr { return true }
	}
	return false
}

func askPassInConn(conn *net.Conn) (pw string, remoteAddrSeen bool, err error) {
	passwordBytes := make([]byte, MaxPasswordLength)
	err = (*conn).SetReadDeadline(time.Now().Add(AskPasswordTimeout))
	if err!=nil {
		return "", false, err
	}
	_, err = (*conn).Read(passwordBytes)
	if err!=nil {
		return "", false, err
	}
	password := strings.TrimSpace(string(bytes.TrimRight(passwordBytes, "\x00")))

	remoteAddr := getRemoteAddr(conn)
	perr(F("remote [%s] password [%s]", remoteAddr, AtonString(password)))

	OtpLog, err := getOtpLog()
	if err!=nil {
		return "", false, EF("get otp log %v", err)
	}

	for _, r := range OtpLog {
		if password == r.Password {
			return "", false, EF("password [%s] was used before by remote [%s]", password, r.Addr)
		}
	}

	remoteAddrSeen = false
	for _, r := range OtpLog {
		if r.Addr == remoteAddr {
			remoteAddrSeen = true
		}
	}

	OtpList, err := getOtpList()
	if err!=nil {
		return "", remoteAddrSeen, err
	}
	if len(OtpList)==0 {
		return "", remoteAddrSeen, EF("empty otp list")
	}

	for _, p := range OtpList {
		if p != password {
			continue
		}

		OtpLogFile, err := os.OpenFile(OtpLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return "", remoteAddrSeen, err
		}
		otprecord := F(
			"%s"+TAB+"%s"+TAB+"%s"+NL,
			password, 
			remoteAddr, 
			time.Now().UTC().Add(OtpPipeLifetime).Format(TimestampLayout),
		)
		if _, err := OtpLogFile.Write([]byte(otprecord)); err!=nil {
			OtpLogFile.Close()
			return "", remoteAddrSeen, err
		}
		if err := OtpLogFile.Sync(); err!=nil {
			OtpLogFile.Close()
			return "", remoteAddrSeen, err
		}
		if err := OtpLogFile.Close(); err!=nil {
			return "", remoteAddrSeen, err
		}

		checkNumValidOtp()

		return password, remoteAddrSeen, nil
	}

	return "", remoteAddrSeen, EF("invalid password [%s]", AtonString(password))
}

func allowAccept(addr string) (allow chan bool, connch chan *net.Conn, err error) {
	l, err := net.Listen("tcp4", addr)
	if err!=nil {
		return
	}
	allow = make(chan bool)
	connch = make(chan *net.Conn)
	go func(allow chan bool, l net.Listener, connch chan *net.Conn) {
		for {
			<-allow

			l.(*net.TCPListener).SetDeadline(time.Now().Add(TcpTimeout))
			conn, err := l.Accept()
			if err!=nil {
				perr(F("ERROR accept incoming connection %v", err))
				connch <- nil
				continue
			}

			remoteAddr := getRemoteAddr(&conn)
			perr(F("DEBUG accepted incoming connection from remote [%s]", remoteAddr))

			if isValidInConn(&conn) {
				perr(F("DEBUG valid incoming connection from remote [%s]", remoteAddr))
				connch <- &conn
				continue
			}

			perr(F("DEBUG asking for password from remote [%s]", remoteAddr))
			pw, remoteAddrSeen, err := askPassInConn(&conn)
			if err!=nil {
				perr(F("ERROR asking for password from remote [%s] %v", remoteAddr, err))
				connch <- nil
				continue
			}

			authmsg := F(
				"ip address %s successfully authenticated"+NL+
					"with one-time password %s"+NL+
					"for duration %d minutes"+NL,
				remoteAddr, pw, int(OtpPipeLifetime.Minutes()),
			)

			if ! remoteAddrSeen {
				authmsg += "WARNING NEW IP ADDRESS"+NL
			}

			if err := conn.SetWriteDeadline(time.Now().UTC().Add(11 * time.Second)); err == nil {
				conn.Write([]byte(authmsg + NL))
			}
			conn.Close()

			if err := tglog(authmsg, TgLogChatIds); err!=nil {
				perr(F("ERROR tglog %v", err))
			}

			perr(F("ip address %s session finishes in %d minutes", remoteAddr, int(OtpPipeLifetime.Minutes())))
			time.AfterFunc(OtpPipeLifetime, func() {
				finmsg := F("ip address %s session finished", remoteAddr)+NL
				if err := tglog(finmsg, TgLogChatIds); err != nil {
					perr(F("ERROR tglog %v", err))
				}
			})

			connch <- nil
		}
	}(allow, l, connch)
	return
}

func allowDial(addr string) (allow chan bool, connch chan *net.Conn, err error) {
	allow = make(chan bool)
	connch = make(chan *net.Conn)
	go func(allow chan bool, addr string, connch chan *net.Conn) {
		for {
			<-allow
			conn, err := net.Dial("tcp4", addr)
			if err == nil {
				connch <- &conn
			} else {
				connch <- nil
			}
		}
	}(allow, addr, connch)
	return
}

type timeoutConn struct {
	Conn net.Conn
}

func (c timeoutConn) Read(buf []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(TcpTimeout))
	return c.Conn.Read(buf)
}

func (c timeoutConn) Write(buf []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(TcpTimeout))
	return c.Conn.Write(buf)
}


func init() {
	var err error

	rand.Seed(time.Now().Unix())

	if len(args) != 2 {
		perr(F("args %+v"+NL, args))
		perr(F("%s", Usage))
		exit(1)
	}

	if os.Getenv("DEBUG") != "" {
		DEBUG = true
	}

	if v := os.Getenv("TcpTimeout"); v != "" {
		TcpTimeout, err = time.ParseDuration(v)
		if err != nil {
			perr(F("ERROR parse TcpTimeout duration %v", err))
			exit(1)
		}
	} else {
		TcpTimeout = TcpTimeoutDef
	}

	if v := os.Getenv("OtpPipeLifetime"); v != "" {
		OtpPipeLifetime, err = time.ParseDuration(v)
		if err != nil {
			perr(F("ERROR parse OtpPipeLifetime duration %v", err))
			exit(1)
		}
	} else {
		OtpPipeLifetime = OtpPipeLifetimeDef
	}

	OtpListPath = os.Getenv("OtpListPath")
	if OtpListPath == "" {
		OtpListPath = OtpListPathDef
	}
	OtpLogPath = os.Getenv("OtpLogPath")
	if OtpLogPath == "" {
		OtpLogPath = OtpLogPathDef
	}

	if v := os.Getenv("TgApiUrl"); v != "" {
		TgApiUrl = v
	}
	perr(F("TgApiUrl [%s]", TgApiUrl))

	TgToken = os.Getenv("TgToken")
	if TgToken == "" {
		perr(F("WARNING empty TgToken env var"))
	}

	for _, i := range strings.Split(os.Getenv("TgLogChatId"), ",") {
		if i == "" {
			continue
		}
		chatid, err := strconv.Atoi(i)
		if err != nil || chatid == 0 {
			perr(F("WARNING invalid TgLogChatId chat id [%s]", i))
		}
		TgLogChatIds = append(TgLogChatIds, chatid)
	}
	if len(TgLogChatIds) == 0 {
		perr("WARNING empty or invalid TgLogChatId env var")
	}

	for _, i := range strings.Split(os.Getenv("TgBossChatId"), ",") {
		if i == "" {
			continue
		}
		chatid, err := strconv.Atoi(i)
		if err != nil || chatid == 0 {
			perr(F("WARNING invalid TgBossChatId chat id [%s]", i))
		}
		TgBossChatIds = append(TgBossChatIds, chatid)
	}
	if len(TgBossChatIds) == 0 {
		perr("WARNING empty or invalid TgBossChatId env var")
	}
	
	TgLogPrefix = os.Getenv("TgLogPrefix")
	perr(F("TgLogPrefix [%s]", TgLogPrefix))
	TgLogSuffix = os.Getenv("TgLogSuffix")
	perr(F("TgLogSuffix [%s]", TgLogSuffix))
	
	NoAuthAddrs = append(NoAuthAddrs, "127.0.0.1")
	NoAuthAddrs = append(NoAuthAddrs, "::1")
	if v := os.Getenv("NoAuthAddrs"); v!="" {
		NoAuthAddrs = nil
		for _, addr := range strings.Fields(v) {
			if addr=="" { continue }
			NoAuthAddrs = append(NoAuthAddrs, addr)
		}
	}
	perr(F("NoAuthAddrs <%d> (%s)", len(NoAuthAddrs), NoAuthAddrs))
}

func main() {
	var err error

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		s := <-sigs
		perr(F("signal [%s] received - exiting", s))
		exit(0)
	}()

	if _, err := getOtpList(); err != nil {
		perr(F("ERROR get otp list %v", err))
		exit(1)
	}

	otplog, err := getOtpLog()
	if err!=nil {
		perr(F("ERROR get otp log %v", err))
		exit(1)
	}
	for _, r := range otplog {
		if tillExpire := r.Expire.Sub(time.Now()); tillExpire>0 {
			remoteAddr := r.Addr
			perr(F("ip address %s session finishes in %d minutes", remoteAddr, int(tillExpire.Minutes())))
			time.AfterFunc(tillExpire, func() {
				finmsg := F("ip address %s session finished", remoteAddr) + NL
				if err := tglog(finmsg, TgLogChatIds); err!=nil {
					perr(F("ERROR tglog %v", err))
				}
			})
		}
	}

	checkNumValidOtp()

	addr1, addr2 := args[0], args[1]

	al1, ch1, err := allowAccept(addr1)
	if err != nil {
		perr(F("ERROR allowAccept [%s] %v", addr1, err))
		exit(1)
	}
	perr("DEBUG started goroutine to accept incoming connections")

	al2, ch2, err := allowDial(addr2)
	if err != nil {
		perr(F("ERROR allowDial [%s] %v", addr2, err))
		exit(1)
	}
	perr("DEBUG started goroutine to dial outcoming connections")

	for {
		al1 <- true
		conn1 := <-ch1
		if conn1 == nil {
			continue
		}
		perr(F(
			"remote [%s] local [%s] ->", 
			(*conn1).RemoteAddr(),
			(*conn1).LocalAddr(),
		))
		go func(conn1 *net.Conn) {
			defer (*conn1).Close()
			al2 <- true
			conn2 := <-ch2
			if conn2==nil { return }
			perr(F(
				"remote [%s] local [%s] -> local [%s] remote [%s]", 
				(*conn1).RemoteAddr(), 
				(*conn1).LocalAddr(), 
				(*conn2).LocalAddr(), 
				(*conn2).RemoteAddr(),
			))
			defer (*conn2).Close()
			tconn1 := timeoutConn{*conn1}
			tconn2 := timeoutConn{*conn2}
			go io.Copy(*conn2, tconn1)
			io.Copy(*conn1, tconn2)
		}(conn1)
	}
}



package shares

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	smb2 "github.com/hirochachacha/go-smb2"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
)

// Codes d'erreur stables rangés dans ShareScan.Errors, préfixés « smb: ».
const (
	smbErrAccessDenied = "smb: access_denied"
	smbErrLogonFailure = "smb: logon_failure"
	smbErrTimeout      = "smb: timeout"
	smbErrPublic       = "smb: public_address"
	smbErrSMB1Only     = "smb: smb1_only"
	smbErrOther        = "smb: error"
)

var errInvalidIP = errors.New("shares: invalid IP address")

// smbTarget décrit l'hôte visé par une énumération.
type smbTarget struct {
	address string // « ip:port » de la connexion TCP
	host    string // nom du serveur dans les chemins UNC
	opts    Options
}

// SMB liste les partages SMB d'un hôte (port 445). Les méthodes sont essayées
// dans l'ordre session Windows, compte fourni, invité, anonyme ; la première
// qui obtient la liste l'emporte. Retourne (nil, nil) si l'hôte ne parle pas
// SMB2 ou si aucune méthode n'est demandée.
//
// Sans opts.AllowPublic, la session et le compte ne sont présentés qu'aux
// adresses privées. Le mot de passe ne figure dans aucune valeur retournée.
func SMB(ctx context.Context, ip string, opts Options) (*model.ShareScan, error) {
	opts = opts.withDefaults()
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return nil, errInvalidIP
	}
	addr = addr.Unmap()

	methods, guarded := planSMB(opts, opts.AllowPublic || isPrivateAddr(addr), sessionSupported)
	if len(methods) == 0 && !guarded {
		return nil, nil
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, opts.Budget)
	defer cancel()

	t := &smbTarget{
		address: net.JoinHostPort(addr.String(), strconv.Itoa(smbPort)),
		host:    uncHost(addr),
		opts:    opts,
	}

	kind, server := t.probe(ctx)
	if err := parent.Err(); err != nil {
		return nil, err
	}
	switch kind {
	case smbNone:
		return nil, nil
	case smbV1Only:
		return &model.ShareScan{Errors: []string{smbErrSMB1Only}, CollectedAt: time.Now()}, nil
	}

	scan := &model.ShareScan{Server: server}
	last := ""
	for _, method := range methods {
		if ctx.Err() != nil {
			// Budget épuisé : les méthodes restantes ne sont pas tentées.
			if last == "" {
				last = smbErrTimeout
			}
			break
		}
		list, user, err := t.run(ctx, method)
		if err != nil {
			last = classifySMB(err, opts.Password)
			continue
		}
		scan.Shares = finishShares(list)
		scan.Auth, scan.User = method, user
		scan.CollectedAt = time.Now()
		return scan, nil
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}

	// Aucune méthode n'a abouti : seul l'échec de la dernière tentée est gardé,
	// précédé du refus de s'authentifier auprès d'une adresse publique.
	if guarded {
		scan.Errors = append(scan.Errors, smbErrPublic)
	}
	if last != "" {
		scan.Errors = append(scan.Errors, last)
	}
	scan.CollectedAt = time.Now()
	return scan, nil
}

// planSMB donne les méthodes à essayer, dans l'ordre. trusted : l'adresse est
// privée ou l'authentification publique est autorisée. guarded signale qu'une
// méthode authentifiée a été écartée parce que l'adresse est publique.
func planSMB(o Options, trusted, sessionOK bool) (methods []string, guarded bool) {
	if o.UseSession && sessionOK {
		if trusted {
			methods = append(methods, model.ShareAuthSession)
		} else {
			guarded = true
		}
	}
	if strings.TrimSpace(o.User) != "" {
		if trusted {
			methods = append(methods, model.ShareAuthAccount)
		} else {
			guarded = true
		}
	}
	if o.TryGuest {
		methods = append(methods, model.ShareAuthGuest, model.ShareAuthAnonymous)
	}
	return methods, guarded
}

// run exécute une méthode et retourne les partages et le compte utilisé.
func (t *smbTarget) run(ctx context.Context, method string) ([]model.Share, string, error) {
	switch method {
	case model.ShareAuthSession:
		return sessionShares(ctx, t.host, t.opts.TestAccess, t.opts.Timeout)
	case model.ShareAuthAccount:
		domain, user := splitAccount(t.opts.Domain, t.opts.User)
		list, err := t.viaLibrary(ctx, domain, user, t.opts.Password)
		if err != nil {
			return nil, "", err
		}
		if domain != "" {
			user = domain + `\` + user
		}
		return list, user, nil
	case model.ShareAuthGuest:
		list, err := t.viaLibrary(ctx, "", "guest", "")
		return list, "", err
	case model.ShareAuthAnonymous:
		list, err := t.viaNullSession(ctx)
		return list, "", err
	}
	return nil, "", errors.New("unknown method")
}

// splitAccount sépare « DOMAINE\nom » quand le domaine n'est pas donné à part.
func splitAccount(domain, user string) (string, string) {
	domain, user = strings.TrimSpace(domain), strings.TrimSpace(user)
	if i := strings.IndexAny(user, `\/`); i >= 0 {
		if domain == "" {
			domain = user[:i]
		}
		user = user[i+1:]
	}
	return domain, user
}

// uncHost donne le nom de serveur utilisable dans un chemin UNC.
func uncHost(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	return strings.NewReplacer(":", "-", "%", "s").Replace(a.String()) + ".ipv6-literal.net"
}

func (t *smbTarget) unc(share string) string { return `\\` + t.host + `\` + share }

// mountable écarte les noms qui ne peuvent pas figurer dans un chemin UNC.
func mountable(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for _, r := range name {
		if r < 0x20 || strings.ContainsRune(`\/:*?"<>|`, r) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Reconnaissance du serveur

type smbKind int

const (
	smbNone   smbKind = iota // rien ne répond en SMB
	smbV1Only                // serveur limité à SMB1
	smbV2                    // serveur SMB2 ou SMB3
)

// probe reconnaît le serveur sans s'authentifier : négociation SMB2, puis
// lecture du nom annoncé dans le défi NTLM. Si SMB2 ne répond pas, une
// négociation SMB1 distingue un vieux serveur d'un port muet.
func (t *smbTarget) probe(ctx context.Context) (smbKind, string) {
	conn, err := dial(ctx, t.address, t.opts.Timeout)
	if err != nil {
		return smbNone, ""
	}
	c := newMiniSMB(ctx, conn, t.opts.Timeout)
	err = c.negotiate()
	if err == nil {
		server := ""
		if ch, cerr := c.challenge(); cerr == nil {
			server = ch.serverName()
		}
		conn.Close()
		return smbV2, server
	}
	conn.Close()
	var st ntStatus
	if errors.As(err, &st) {
		// Réponse SMB2 en bonne et due forme, mais nos dialectes sont refusés
		// (serveur limité à SMB 3.1.1) : la bibliothèque saura lui parler.
		return smbV2, ""
	}
	if ctx.Err() != nil {
		return smbNone, ""
	}
	if probeSMB1(ctx, t.address, t.opts.Timeout) {
		return smbV1Only, ""
	}
	return smbNone, ""
}

// ---------------------------------------------------------------------------
// Compte et invité : bibliothèque go-smb2 (NTLMv2, signature)

// maxLibraryMessage borne un message remis à go-smb2 (ses lectures ne
// dépassent pas 1 Mio de charge).
const maxLibraryMessage = 2 << 20

// errLibraryPanic : go-smb2 a paniqué en décodant une réponse.
var errLibraryPanic = errors.New("unexpected smb2 reply")

// guardedConn protège go-smb2 d'un serveur défaillant ou hostile, et borne ses
// échanges dans le temps.
//
// La goroutine de réception de la bibliothèque lit les en-têtes sans vérifier
// la taille des messages : un message trop court y provoquerait une panique
// que rien ne peut rattraper. Chaque message est donc lu en entier et contrôlé
// ici avant de lui être remis ; un message invalide devient une erreur de
// lecture, qui ferme proprement la session.
//
// L'échéance est repoussée à chaque écriture : chaque échange dispose du
// délai par connexion, sans dépasser le budget de l'hôte.
type guardedConn struct {
	net.Conn
	ctx     context.Context
	timeout time.Duration
	pending []byte // message contrôlé, pas encore remis en entier
}

func (c *guardedConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetDeadline(ioDeadline(c.ctx, c.timeout))
	return c.Conn.Write(b)
}

func (c *guardedConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if hdr[0] != 0 || n > maxLibraryMessage {
			return 0, errNotSMB2
		}
		msg := make([]byte, 4+n)
		copy(msg, hdr[:])
		if _, err := io.ReadFull(c.Conn, msg[4:]); err != nil {
			return 0, err
		}
		if !validSMB2Message(msg[4:]) {
			return 0, errNotSMB2
		}
		c.pending = msg
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// validSMB2Message vérifie le cadre d'un message reçu : un message chiffré
// assez long pour son en-tête, ou une chaîne de réponses dont chacune porte un
// en-tête complet.
func validSMB2Message(b []byte) bool {
	if len(b) >= 4 && string(b[:4]) == "\xfdSMB" {
		return len(b) >= 52+smb2HeaderLen
	}
	for {
		if len(b) < smb2HeaderLen || string(b[:4]) != "\xfeSMB" || le.Uint16(b[4:]) != smb2HeaderLen {
			return false
		}
		next := int(le.Uint32(b[20:]))
		if next == 0 {
			return true
		}
		if next < smb2HeaderLen || next > len(b)-smb2HeaderLen {
			return false
		}
		b = b[next:]
	}
}

// viaLibrary ouvre une session NTLM et liste les partages.
func (t *smbTarget) viaLibrary(ctx context.Context, domain, user, password string) (list []model.Share, err error) {
	raw, err := dial(ctx, t.address, t.opts.Timeout)
	if err != nil {
		return nil, err
	}
	conn := &guardedConn{Conn: raw, ctx: ctx, timeout: t.opts.Timeout}
	defer conn.Close()
	_ = raw.SetDeadline(ioDeadline(ctx, t.opts.Timeout))
	// Seconde protection : une panique de la bibliothèque dans le décodage
	// d'une réponse est traitée comme une panne de l'hôte.
	defer func() {
		if r := recover(); r != nil {
			crashlog.Report("partages SMB", fmt.Sprintf("panique : %v", r), string(debug.Stack()))
			list, err = nil, errLibraryPanic
		}
	}()

	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: user, Password: password, Domain: domain}}
	sess, err := d.DialContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	sess = sess.WithContext(ctx)
	defer sess.Logoff()

	list, err = t.enumLibrary(ctx, sess)
	if err != nil {
		return nil, err
	}
	list = finishShares(list)
	if t.opts.TestAccess {
		tested := 0
		for i := range list {
			if list[i].Kind != model.ShareKindDisk {
				continue
			}
			if tested >= maxAccessTests || ctx.Err() != nil {
				break
			}
			tested++
			list[i].Access = t.accessLibrary(ctx, sess, list[i].Name)
		}
	}
	return list, nil
}

// filePipe adapte un tube nommé de go-smb2 : les lectures et écritures se
// font toujours à la position 0, la seule qui ait un sens sur un tube.
type filePipe struct{ f *smb2.File }

func (p filePipe) Read(b []byte) (int, error)  { return p.f.ReadAt(b, 0) }
func (p filePipe) Write(b []byte) (int, error) { return p.f.WriteAt(b, 0) }

// enumLibrary interroge le service srvsvc par le tube IPC$\srvsvc pour obtenir
// nom, type et commentaire ; si l'échange échoue sans refus net, la liste de
// noms de la bibliothèque sert de repli.
func (t *smbTarget) enumLibrary(ctx context.Context, sess *smb2.Session) ([]model.Share, error) {
	list, err := t.enumPipe(ctx, sess)
	if err == nil {
		return list, nil
	}
	if code := classifySMB(err, ""); code == smbErrAccessDenied || code == smbErrTimeout || ctx.Err() != nil {
		return nil, err
	}
	names, lerr := sess.ListSharenames()
	if lerr != nil {
		return nil, err
	}
	list = make([]model.Share, 0, len(names))
	for _, n := range names {
		list = append(list, namedShare(n))
	}
	return list, nil
}

func (t *smbTarget) enumPipe(ctx context.Context, sess *smb2.Session) ([]model.Share, error) {
	ipc, err := sess.Mount(t.unc("IPC$"))
	if err != nil {
		return nil, err
	}
	ipc = ipc.WithContext(ctx)
	defer ipc.Umount()
	// Ouverture d'un tube existant (jamais de création) : le transport RPC.
	f, err := ipc.OpenFile("srvsvc", os.O_RDWR, 0o666)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return netShareEnum(filePipe{f}, `\\`+t.host)
}

// accessLibrary monte un partage et lit une entrée de sa racine. Lecture
// seule : rien n'est créé ni modifié.
func (t *smbTarget) accessLibrary(ctx context.Context, sess *smb2.Session, name string) string {
	if !mountable(name) {
		return ""
	}
	fs, err := sess.Mount(t.unc(name))
	if err != nil {
		return accessFromError(err)
	}
	fs = fs.WithContext(ctx)
	defer fs.Umount()
	dir, err := fs.Open("")
	if err != nil {
		return accessFromError(err)
	}
	defer dir.Close()
	if _, err := dir.Readdir(1); err != nil && err != io.EOF {
		return accessFromError(err)
	}
	return model.ShareAccessRead
}

// accessFromError traduit l'échec d'un test d'accès : « denied » pour un
// refus, vide (non déterminé) pour une panne sans rapport avec les droits.
func accessFromError(err error) string {
	switch classifySMB(err, "") {
	case smbErrAccessDenied, smbErrLogonFailure:
		return model.ShareAccessDenied
	}
	return ""
}

// ---------------------------------------------------------------------------
// Session anonyme : client SMB2 minimal

// viaNullSession ouvre une session anonyme et liste les partages.
func (t *smbTarget) viaNullSession(ctx context.Context) ([]model.Share, error) {
	conn, err := dial(ctx, t.address, t.opts.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	c := newMiniSMB(ctx, conn, t.opts.Timeout)
	if err := c.negotiate(); err != nil {
		return nil, err
	}
	if err := c.loginAnonymous(); err != nil {
		return nil, err
	}
	defer c.logoff()

	if err := c.treeConnect(t.unc("IPC$")); err != nil {
		return nil, err
	}
	fid, err := c.create("srvsvc", pipeAccess, shareReadWrite, 0)
	if err != nil {
		return nil, err
	}
	list, err := netShareEnum(&miniPipe{c: c, fid: fid}, `\\`+t.host)
	c.close(fid)
	c.treeDisconnect()
	if err != nil {
		return nil, err
	}

	list = finishShares(list)
	if t.opts.TestAccess {
		tested := 0
		for i := range list {
			if list[i].Kind != model.ShareKindDisk {
				continue
			}
			if tested >= maxAccessTests || ctx.Err() != nil {
				break
			}
			tested++
			list[i].Access = t.accessNull(c, list[i].Name)
		}
	}
	return list, nil
}

// accessNull monte un partage en session anonyme et lit une entrée de sa
// racine. Lecture seule.
func (t *smbTarget) accessNull(c *miniSMB, name string) string {
	if !mountable(name) {
		return ""
	}
	if err := c.treeConnect(t.unc(name)); err != nil {
		return accessFromError(err)
	}
	defer c.treeDisconnect()
	fid, err := c.create("", dirAccess, shareAll, optDirectory)
	if err != nil {
		return accessFromError(err)
	}
	defer c.close(fid)
	if err := c.listOne(fid); err != nil {
		return accessFromError(err)
	}
	return model.ShareAccessRead
}

// ---------------------------------------------------------------------------
// Description des partages

// Types de partage du service srvsvc (octet de poids faible de shi1_type).
const (
	stypeDisk   = 0
	stypePrintQ = 1
	stypeDevice = 2
	stypeIPC    = 3
)

// typedShare décrit un partage à partir de la réponse du service srvsvc.
func typedShare(name string, stype uint32, remark string) model.Share {
	s := model.Share{
		Protocol: model.ShareSMB,
		Name:     cleanText(name, maxNameLen),
		Comment:  cleanText(remark, maxCommentLen),
	}
	s.Hidden = strings.HasSuffix(s.Name, "$")
	// Les bits hauts (spécial, temporaire, grappe) ne changent pas la nature.
	switch stype & 0xFF {
	case stypePrintQ:
		s.Kind = model.ShareKindPrinter
	case stypeDevice:
		s.Kind = model.ShareKindDevice
	case stypeIPC:
		s.Kind = model.ShareKindIPC
	default:
		s.Kind = model.ShareKindDisk
	}
	return s
}

// namedShare décrit un partage dont seul le nom est connu.
func namedShare(name string) model.Share {
	s := model.Share{Protocol: model.ShareSMB, Name: cleanText(name, maxNameLen), Kind: model.ShareKindDisk}
	s.Hidden = strings.HasSuffix(s.Name, "$")
	if strings.EqualFold(s.Name, "IPC$") {
		s.Kind = model.ShareKindIPC
	}
	return s
}

// ---------------------------------------------------------------------------
// Classement des erreurs

// codeError porte un code d'erreur déjà classé (session Windows).
type codeError struct {
	code   string // smbErr*
	detail string
}

func (e *codeError) Error() string {
	if e.detail != "" {
		return e.code + ": " + e.detail
	}
	return e.code
}

// classifySMB réduit une erreur à un code stable. Le détail éventuel est
// court, nettoyé, et le mot de passe en est retiré par précaution.
func classifySMB(err error, password string) string {
	var ce *codeError
	if errors.As(err, &ce) {
		return ce.Error()
	}

	var code uint32
	var st ntStatus
	var re *smb2.ResponseError
	switch {
	case errors.As(err, &st):
		code = uint32(st)
	case errors.As(err, &re):
		code = re.Code
	}
	if code != 0 {
		switch code {
		case 0xC0000022, // STATUS_ACCESS_DENIED
			0xC00000CA, // STATUS_NETWORK_ACCESS_DENIED
			0xC0000061: // STATUS_PRIVILEGE_NOT_HELD
			return smbErrAccessDenied
		case 0xC000006D, // STATUS_LOGON_FAILURE
			0xC000006E, // STATUS_ACCOUNT_RESTRICTION
			0xC000006F, // STATUS_INVALID_LOGON_HOURS
			0xC0000070, // STATUS_INVALID_WORKSTATION
			0xC0000071, // STATUS_PASSWORD_EXPIRED
			0xC0000072, // STATUS_ACCOUNT_DISABLED
			0xC000006A, // STATUS_WRONG_PASSWORD
			0xC0000064, // STATUS_NO_SUCH_USER
			0xC000005E, // STATUS_NO_LOGON_SERVERS
			0xC000015B, // STATUS_LOGON_TYPE_NOT_GRANTED
			0xC000018C, // STATUS_TRUSTED_DOMAIN_FAILURE
			0xC000018D, // STATUS_TRUSTED_RELATIONSHIP_FAILURE
			0xC0000193, // STATUS_ACCOUNT_EXPIRED
			0xC0000224, // STATUS_PASSWORD_MUST_CHANGE
			0xC0000234: // STATUS_ACCOUNT_LOCKED_OUT
			return smbErrLogonFailure
		case 0xC00000B5: // STATUS_IO_TIMEOUT
			return smbErrTimeout
		}
		return fmt.Sprintf("%s: 0x%08X", smbErrOther, code)
	}

	if errors.Is(err, os.ErrPermission) || errors.Is(err, errRPCAccessDenied) {
		return smbErrAccessDenied
	}
	if isTimeout(err) {
		return smbErrTimeout
	}
	detail := err.Error()
	if password != "" {
		detail = strings.ReplaceAll(detail, password, "***")
	}
	if detail = cleanText(detail, 80); detail == "" {
		return smbErrOther
	}
	return smbErrOther + ": " + detail
}

// isTimeout reconnaît un dépassement de délai, y compris ceux que go-smb2
// enveloppe dans ses propres types d'erreur.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var te *smb2.TransportError
	if errors.As(err, &te) && te.Err != nil && te.Err != err {
		return isTimeout(te.Err)
	}
	var ce *smb2.ContextError
	if errors.As(err, &ce) {
		return ce.Err == context.DeadlineExceeded
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

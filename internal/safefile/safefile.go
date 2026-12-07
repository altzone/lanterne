// Package safefile lit et écrit les fichiers de données de sorte qu'une
// coupure de courant, un antivirus qui tient le fichier ou un contenu abîmé
// ne fassent jamais perdre ce qu'ils contenaient.
package safefile

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"time"
)

const (
	// BackupSuffix : version précédente, gardée à chaque écriture.
	BackupSuffix = ".bak"
	// CorruptSuffix : fichier illisible mis de côté au lieu d'être écrasé.
	CorruptSuffix = ".corrompu"
	tmpSuffix     = ".tmp"
)

// Write remplace le contenu de path. Les données sont écrites à côté, vidées
// sur le disque, puis mises en place d'un seul renommage : à tout instant
// path contient l'ancienne version entière ou la nouvelle. L'ancienne est
// gardée sous path+BackupSuffix.
//
// Les écritures d'un même fichier doivent être sérialisées par l'appelant.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteFunc est Write pour un contenu produit au fil de l'eau.
func WriteFunc(path string, perm os.FileMode, fill func(w io.Writer) error) error {
	tmp := path + tmpSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	err = fill(f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	backup(path)
	if err := replace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// backup garde la version en place sous un second nom, sans jamais retirer
// path : un lien quand le disque le permet, une copie sinon. Un échec n'est
// pas une erreur, la copie de secours est un filet et non une promesse.
func backup(path string) {
	if _, err := os.Stat(path); err != nil {
		return
	}
	bak := path + BackupSuffix
	_ = os.Remove(bak)
	if os.Link(path, bak) == nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if os.WriteFile(bak+tmpSuffix, data, 0o600) == nil {
		_ = replace(bak+tmpSuffix, bak)
	}
}

// retryDelays : un antivirus ou l'indexation de Windows tiennent parfois un
// fichier quelques dizaines de millisecondes ; le renommage est retenté.
var retryDelays = []time.Duration{10 * time.Millisecond, 40 * time.Millisecond, 120 * time.Millisecond, 300 * time.Millisecond}

var rename = os.Rename // remplacé dans les tests

func replace(from, to string) error {
	err := rename(from, to)
	for _, d := range retryDelays {
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			break
		}
		time.Sleep(d)
		err = rename(from, to)
	}
	return err
}

// Remove efface path et tout ce que ce paquet a pu laisser à côté : version
// précédente, fichier illisible mis de côté, écriture inachevée. Un fichier
// absent n'est pas une erreur ; un fichier tenu un instant par un autre
// programme est réessayé.
func Remove(path string) error {
	var first error
	for _, suffix := range []string{"", BackupSuffix, CorruptSuffix, tmpSuffix, BackupSuffix + tmpSuffix} {
		if err := remove(path + suffix); err != nil && first == nil {
			first = err
		}
	}
	return first
}

var unlink = os.Remove // remplacé dans les tests

func remove(path string) error {
	err := unlink(path)
	for _, d := range retryDelays {
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		time.Sleep(d)
		err = unlink(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Outcome dit ce que Read a trouvé.
type Outcome int

const (
	// Missing : le fichier n'existe pas (premier lancement, ou remise à zéro
	// voulue par l'utilisateur). decode n'a rien reçu.
	Missing Outcome = iota
	// Loaded : le fichier a été lu.
	Loaded
	// Restored : le fichier était illisible ; la version précédente a été
	// reprise, l'illisible est gardé sous path+CorruptSuffix.
	Restored
	// Lost : le fichier était illisible et aucune version précédente n'a pu
	// le remplacer. S'il a pu être déplacé, il est sous path+CorruptSuffix.
	Lost
)

// Read lit path et confie son contenu à decode, qui retourne une erreur s'il
// ne peut pas le comprendre et ne doit alors rien avoir modifié. Un fichier
// illisible n'est jamais laissé en place pour être écrasé par la prochaine
// écriture : il est mis de côté, et la version précédente est essayée.
func Read(path string, decode func(data []byte) error) Outcome {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Missing
	}
	if err == nil && decode(data) == nil {
		return Loaded
	}
	if err == nil {
		_ = os.Remove(path + CorruptSuffix)
		_ = replace(path, path+CorruptSuffix)
	}
	if prev, err := os.ReadFile(path + BackupSuffix); err == nil && decode(prev) == nil {
		return Restored
	}
	return Lost
}

// Commande ouigen : fabrique internal/oui/data/oui.txt.gz à partir du
// registre IEEE (MA-L, MA-M, MA-S).
//
// Deux formats d'entrée sont acceptés :
//   - les CSV officiels de l'IEEE (oui.csv, mam.csv, oui36.csv) ;
//   - le JSON du paquet npm « oui-data » (index.json), miroir du même registre.
//
// Usage : go run ./tools/ouigen -out internal/oui/data/oui.txt.gz fichier...
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

func main() {
	out := flag.String("out", "internal/oui/data/oui.txt.gz", "fichier produit")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: ouigen [-out fichier] oui.csv|index.json ...")
		os.Exit(2)
	}
	entries := map[string]string{}
	for _, path := range flag.Args() {
		var err error
		if strings.HasSuffix(strings.ToLower(path), ".json") {
			err = readJSON(path, entries)
		} else {
			err = readCSV(path, entries)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, path+":", err)
			os.Exit(1)
		}
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	bw := bufio.NewWriter(zw)
	for _, k := range keys {
		fmt.Fprintf(bw, "%s\t%s\n", k, entries[k])
	}
	bw.Flush()
	zw.Close()
	f.Close()
	fmt.Printf("%d préfixes écrits dans %s\n", len(keys), *out)
}

// clean ne garde que le nom de l'organisation, sur une ligne.
func clean(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.Join(strings.Fields(s), " ")
	return strings.TrimSpace(s)
}

func add(entries map[string]string, prefix, name string) {
	prefix = strings.ToUpper(strings.TrimSpace(prefix))
	name = clean(name)
	if name == "" || name == "Private" || name == "IEEE Registration Authority" {
		return
	}
	switch len(prefix) {
	case 6, 7, 9:
		entries[prefix] = name
	}
}

func readJSON(path string, entries map[string]string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for k, v := range m {
		add(entries, k, v)
	}
	return nil
}

// readCSV lit un CSV IEEE : Registry,Assignment,Organization Name,Organization Address.
func readCSV(path string, entries map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 || rec[0] == "Registry" {
			continue
		}
		add(entries, rec[1], rec[2])
	}
}

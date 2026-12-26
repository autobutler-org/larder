package backup

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/autobutler-org/larder/internal/keys"
	"github.com/jackc/pgx/v5"
)

// A snapshot is an age file. Inside are lines of JSON and the tables as COPY
// writes them:
//
//	{"format":1,"schema":11,"taken":"…"}
//	{"table":"data_keys","columns":["id",…]}
//	<length><bytes> … <length 0>
//	… more tables …
//	{}
//	<HMAC of everything before it, 32 bytes>
//
// A length has 4 bytes, the highest first.

const (
	format = 1
	// maxChunk is the most bytes in one piece of a table.
	maxChunk = 1 << 20
	// maxLine is the longest line of JSON.
	maxLine = 64 << 10

	nameLayout = "20060102T150405Z"
)

// table is a table that a snapshot has. where leaves out rows, if it is set.
type table struct{ name, where string }

// tables is what a snapshot has, each table after those it refers to.
func tables() []table {
	return []table{
		{"data_keys", ""},
		{"token_keys", ""},
		{"tokens", ""},
		// The other states are writes in progress.
		{"objects", "state = 'ready'"},
		{"contents", ""},
		{"manifests", ""},
		{"tags", ""},
		{"tag_checks", ""},
		{"hosted_tags", ""},
		{"hosted_referrers", ""},
		{"go_versions", ""},
		{"sightings", ""},
		{"repositories", ""},
		{"watched_tags", ""},
		{"removed_objects", ""},
	}
}

// leftOut are the tables a snapshot does not have, with the reason.
func leftOut() map[string]string {
	return map[string]string{
		"schema_migrations": "a restore migrates the database itself",
		"uploads":           "unfinished pushes start over",
		"upload_segments":   "unfinished pushes start over",
		"fetches":           "claims of servers that ran then",
		"go_index":          "larder reads the index again, and it is large",
		"go_index_state":    "it is about the table that is left out",
		"pauses":            "what upstreams asked for then",
		"servers":           "the servers that ran then",
		"jobs":              "claims of servers that ran then",
		"backup_sets":       "a restored database begins a set of its own",
		"backup_drops":      "it is about the set that is left out",
		"unknown_objects":   "the bucket is listed again",
		"bucket_turns":      "without them larder notices that the database is older than the bucket",
	}
}

type header struct {
	Format int       `json:"format"`
	Schema int       `json:"schema"`
	Taken  time.Time `json:"taken"`
}

// section begins a table. Without one it ends the snapshot.
type section struct {
	Table   string   `json:"table,omitempty"`
	Columns []string `json:"columns,omitempty"`
}

func snapshotName(taken time.Time) string {
	return snapshots + taken.UTC().Format(nameLayout) + "-" + rand.Text()[:8]
}

// snapshotTime reads the time from a name in a set.
func snapshotTime(name string) (time.Time, bool) {
	stamp, _, _ := strings.Cut(strings.TrimPrefix(name, snapshots), "-")
	at, err := time.Parse(nameLayout, stamp)
	return at, err == nil
}

// session makes COPY write and read the same text whatever the settings of
// the server, and keeps those settings from ending a long transaction.
func session(ctx context.Context, tx pgx.Tx) error {
	for _, setting := range []string{
		"datestyle = 'ISO, MDY'", "timezone = 'UTC'", "statement_timeout = 0", "idle_in_transaction_session_timeout = 0",
	} {
		if _, err := tx.Exec(ctx, "SET LOCAL "+setting); err != nil {
			return fmt.Errorf("prepare the transaction: %w", err)
		}
	}
	return nil
}

// writeSnapshot writes the tables as tx sees them to key in the backup bucket.
// The object exists only once it is complete.
func (b *Backup) writeSnapshot(ctx context.Context, tx pgx.Tx, h header, key string) error {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	r, w := io.Pipe()
	failed := make(chan error, 1)
	go func() {
		err := encode(ctx, tx, b.root, h, w)
		if err != nil {
			// As text, because the client takes an unexpected EOF for the end.
			_ = w.CloseWithError(errors.New(err.Error()))
		} else {
			_ = w.Close()
		}
		failed <- err
	}()
	_, err := b.kept.client.PutObject(ctx, b.kept.name, key, r, -1, options())
	_ = r.CloseWithError(errors.New("the upload ended"))
	// tx must not be in use any more.
	if source := <-failed; source != nil && err != nil {
		// The upload failing makes the copy fail too, and the other way round.
		return fmt.Errorf("write the snapshot: %w; %w", err, source)
	} else if source != nil || err != nil {
		return fmt.Errorf("write the snapshot: %w", errors.Join(source, err, b.kept.remove(context.WithoutCancel(ctx), key)))
	}
	return nil
}

func encode(ctx context.Context, tx pgx.Tx, root *keys.Root, h header, to io.Writer) error {
	if err := session(ctx, tx); err != nil {
		return err
	}
	sealed, err := root.Seal(to)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	mac := root.SnapshotMAC()
	out := io.MultiWriter(sealed, mac)
	lines := json.NewEncoder(out)
	if err := lines.Encode(h); err != nil {
		return err
	}
	for _, t := range tables() {
		columns, err := columnsOf(ctx, tx, t.name)
		if err != nil {
			return err
		}
		if err := lines.Encode(section{t.name, columns}); err != nil {
			return err
		}
		query := "SELECT " + identifiers(columns) + " FROM " + pgx.Identifier{t.name}.Sanitize()
		if t.where != "" {
			query += " WHERE " + t.where
		}
		// COPY gives one row at a time.
		rows := bufio.NewWriterSize(chunks{out}, 64<<10)
		if _, err := tx.Conn().PgConn().CopyTo(ctx, rows, "COPY ("+query+") TO STDOUT"); err != nil {
			return fmt.Errorf("copy the table %s: %w", t.name, err)
		}
		if err := errors.Join(rows.Flush(), binary.Write(out, binary.BigEndian, uint32(0))); err != nil {
			return err
		}
	}
	if err := lines.Encode(section{}); err != nil {
		return err
	}
	if _, err := sealed.Write(mac.Sum(nil)); err != nil {
		return err
	}
	return sealed.Close()
}

// columnsOf lists the columns a table has values in.
func columnsOf(ctx context.Context, tx pgx.Tx, name string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT attname::text FROM pg_attribute
		WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped AND attgenerated = '' ORDER BY attnum`, pgx.Identifier{name}.Sanitize())
	if err != nil {
		return nil, fmt.Errorf("list the columns of %s: %w", name, err)
	}
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err == nil && len(columns) == 0 {
		err = errors.New("there is no such table")
	}
	if err != nil {
		return nil, fmt.Errorf("list the columns of %s: %w", name, err)
	}
	return columns, nil
}

func identifiers(names []string) string {
	quoted := make([]string, 0, len(names))
	for _, name := range names {
		quoted = append(quoted, pgx.Identifier{name}.Sanitize())
	}
	return strings.Join(quoted, ", ")
}

// chunks writes each piece after its length.
type chunks struct{ w io.Writer }

func (c chunks) Write(p []byte) (n int, err error) {
	for piece := range slices.Chunk(p, maxChunk) {
		if err := binary.Write(c.w, binary.BigEndian, uint32(len(piece))); err != nil {
			return n, err
		}
		m, err := c.w.Write(piece)
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// unchunked reads what chunks wrote, up to the length 0.
type unchunked struct {
	r    io.Reader
	left uint32
	done bool
}

func (u *unchunked) Read(p []byte) (int, error) {
	if u.done {
		return 0, io.EOF
	}
	if u.left == 0 {
		if err := binary.Read(u.r, binary.BigEndian, &u.left); err != nil {
			return 0, cut(err)
		}
		if u.left == 0 {
			u.done = true
			return 0, io.EOF
		}
		if u.left > maxChunk {
			return 0, errors.New("the snapshot is damaged")
		}
	}
	n, err := u.r.Read(p[:min(len(p), int(u.left))])
	u.left -= uint32(n)
	return n, cut(err)
}

// cut makes an early end an error.
func cut(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("the snapshot ends too early")
	}
	return err
}

// decoder reads a snapshot.
type decoder struct {
	header
	// all is everything, and signed the same without what the HMAC does not
	// cover: itself.
	all    *bufio.Reader
	signed io.Reader
	check  func([]byte) bool
}

func decode(root *keys.Root, sealed io.Reader) (*decoder, error) {
	plain, err := root.Unseal(sealed)
	if err != nil {
		return nil, err
	}
	sum, check := root.SnapshotCheck()
	all := bufio.NewReaderSize(plain, maxLine)
	d := &decoder{all: all, signed: io.TeeReader(all, sum), check: check}
	if err := d.line(&d.header); err != nil {
		return nil, err
	}
	if d.Format != format {
		return nil, fmt.Errorf("it has format %d, and this larder reads %d; use the larder that wrote it", d.Format, format)
	}
	return d, nil
}

func (d *decoder) line(to any) error {
	// Seen first, and then read through the HMAC.
	raw, err := d.peekLine()
	if err != nil {
		return err
	}
	line := make([]byte, raw)
	if _, err := io.ReadFull(d.signed, line); err != nil {
		return cut(err)
	}
	if err := json.Unmarshal(line, to); err != nil {
		return errors.New("the snapshot is damaged")
	}
	return nil
}

// peekLine returns the length of the next line with its end.
func (d *decoder) peekLine() (int, error) {
	for size := 256; ; size *= 2 {
		seen, err := d.all.Peek(min(size, maxLine))
		if at := slices.Index(seen, '\n'); at >= 0 {
			return at + 1, nil
		}
		if err != nil {
			return 0, cut(err)
		}
		if size >= maxLine {
			return 0, errors.New("the snapshot is damaged")
		}
	}
}

// load copies every table into the empty tables tx sees, and makes sure that
// larder wrote all of it. After an error tx must be undone.
func (d *decoder) load(ctx context.Context, tx pgx.Tx) error {
	for {
		var next section
		if err := d.line(&next); err != nil {
			return err
		}
		if next.Table == "" {
			break
		}
		// Not only a name: Postgres would look in its own catalog first.
		var target string
		err := tx.QueryRow(ctx, `SELECT format('%I.%I', nspname, relname) FROM pg_class JOIN pg_namespace ON pg_namespace.oid = relnamespace
			WHERE nspname = current_schema() AND relname = $1 AND relkind = 'r' AND relname <> 'schema_migrations'`, next.Table).Scan(&target)
		if err != nil {
			return fmt.Errorf("find the table %q: %w", next.Table, err)
		}
		rows := &unchunked{r: d.signed}
		if _, err := tx.Conn().PgConn().CopyFrom(ctx, rows, "COPY "+target+" ("+identifiers(next.Columns)+") FROM STDIN"); err != nil {
			return fmt.Errorf("fill the table %s: %w", next.Table, err)
		}
		if !rows.done {
			return errors.New("the snapshot is damaged")
		}
	}
	mac := make([]byte, sha256.Size)
	if _, err := io.ReadFull(d.all, mac); err != nil {
		return cut(err)
	}
	// age checks the end only when it is read.
	if _, err := d.all.ReadByte(); !errors.Is(err, io.EOF) {
		return errors.New("the snapshot is damaged")
	}
	if !d.check(mac) {
		return errors.New("it was not written with a root key in encryption.root_key_files")
	}
	return nil
}

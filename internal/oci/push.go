package oci

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/autobutler-org/larder/internal/login"
	"github.com/autobutler-org/larder/internal/registry"
	"github.com/autobutler-org/larder/internal/store"
	"github.com/autobutler-org/larder/internal/telemetry"
)

const (
	// idleTimeout is how long a client that sends a body may pause.
	idleTimeout = 30 * time.Second
	// maxTags is the most tags in one answer.
	maxTags = 1000
)

var (
	uploadID     = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	contentRange = regexp.MustCompile(`^([0-9]{1,18})-([0-9]{1,18})$`)
)

// hosted answers a request for a hosted repository, from a caller with access.
func (h handler) hosted(w http.ResponseWriter, r *http.Request, on target) {
	switch on.route {
	case routeManifest:
		h.manifest(w, r, on)
	case routeBlob:
		if r.Method == http.MethodDelete {
			h.remove(w, r, "BLOB_UNKNOWN", h.store.Delete(r.Context(), on.name, store.KindBlob, on.reference))
			return
		}
		content, err := h.reg.HostedBlob(r.Context(), on.name, on.reference, whole(r))
		if err != nil {
			refuse(w, r, err, "BLOB_UNKNOWN")
			return
		}
		send(w, r, content)
	case routeUploads:
		h.beginUpload(w, r, on)
	case routeUpload:
		h.upload(w, r, on)
	case routeTags:
		h.tags(w, r, on)
	case routeReferrers:
		h.referrers(w, r, on)
	}
}

func (h handler) manifest(w http.ResponseWriter, r *http.Request, on target) {
	switch r.Method {
	case http.MethodPut:
		h.pushManifest(w, r, on)
	case http.MethodDelete:
		var err error
		if digestPattern.MatchString(on.reference) {
			err = h.store.Delete(r.Context(), on.name, store.KindManifest, on.reference)
		} else {
			err = h.store.DeleteTag(r.Context(), on.name, on.reference)
		}
		h.remove(w, r, "MANIFEST_UNKNOWN", err)
	default:
		content, err := h.reg.HostedManifest(r.Context(), on.name, on.reference, whole(r))
		if err != nil {
			refuse(w, r, err, "MANIFEST_UNKNOWN")
			return
		}
		send(w, r, content)
	}
}

// remove answers a delete that ended with err.
func (h handler) remove(w http.ResponseWriter, r *http.Request, unknown string, err error) {
	telemetry.Describe(r.Context()).Operation = "delete"
	if err != nil {
		refuse(w, r, err, unknown)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h handler) pushManifest(w http.ResponseWriter, r *http.Request, on target) {
	telemetry.Describe(r.Context()).Operation = "push"
	raw, err := io.ReadAll(io.LimitReader(incoming(w, r), registry.MaxManifest+1))
	if err != nil {
		refuse(w, r, &store.SourceError{Err: err}, "")
		return
	}
	if len(raw) > registry.MaxManifest {
		login.Fail(w, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "a manifest may have 4 MiB at most")
		return
	}
	// An unusable type is refused as an unknown one.
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	digest, subject, err := h.reg.PushManifest(r.Context(), on.name, on.reference, mediaType, raw)
	if err != nil {
		refuse(w, r, err, "")
		return
	}
	if subject != "" {
		w.Header().Set("Oci-Subject", subject)
	}
	created(w, "/v2/"+on.name+"/manifests/"+digest, digest)
}

func created(w http.ResponseWriter, location, digest string) {
	w.Header().Set("Location", location)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

// beginUpload mounts a blob, stores one that came along, or starts an upload.
func (h handler) beginUpload(w http.ResponseWriter, r *http.Request, on target) {
	info, query := telemetry.Describe(r.Context()), r.URL.Query()
	if digest := query.Get("digest"); digest != "" {
		info.Reference = digest
		if !digestPattern.MatchString(digest) {
			login.Fail(w, http.StatusBadRequest, "DIGEST_INVALID", "the digest is not a sha256 digest")
			return
		}
		if err := h.store.PutBlob(r.Context(), on.name, digest, r.ContentLength, incoming(w, r)); err != nil {
			refuse(w, r, err, "")
			return
		}
		created(w, "/v2/"+on.name+"/blobs/"+digest, digest)
		return
	}
	// Whatever keeps a mount from working, the answer is a normal upload. It
	// does not tell a missing blob from one the caller may not read.
	digest, from := query.Get("mount"), query.Get("from")
	if digestPattern.MatchString(digest) && len(from) <= maxName && h.reg.Hosted(from) && login.MayRead(r, from) {
		err := h.store.Mount(r.Context(), from, on.name, digest)
		if err == nil {
			info.Reference = digest
			created(w, "/v2/"+on.name+"/blobs/"+digest, digest)
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			refuse(w, r, err, "")
			return
		}
	}
	id, err := h.store.BeginUpload(r.Context(), on.name)
	if err != nil {
		refuse(w, r, err, "")
		return
	}
	progress(w, on.name, id, 0)
	w.WriteHeader(http.StatusAccepted)
}

// progress sets the headers that say where an upload goes on.
func progress(w http.ResponseWriter, name, id string, size int64) {
	w.Header().Set("Location", "/v2/"+name+"/blobs/uploads/"+id)
	w.Header().Set("Docker-Upload-Uuid", id)
	// The protocol has no way to say "nothing yet".
	w.Header().Set("Range", "0-"+strconv.FormatInt(max(size-1, 0), 10))
}

// upload serves an upload that was begun.
func (h handler) upload(w http.ResponseWriter, r *http.Request, on target) {
	const unknown = "BLOB_UPLOAD_UNKNOWN"
	id := on.reference
	if !uploadID.MatchString(id) {
		refuse(w, r, store.ErrNotFound, unknown)
		return
	}
	fail := func(err error) {
		if offset, ok := errors.AsType[*store.OffsetError](err); ok {
			progress(w, on.name, id, offset.Size)
			login.Fail(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", offset.Error())
			return
		}
		refuse(w, r, err, unknown)
	}
	switch r.Method {
	case http.MethodGet:
		size, err := h.store.UploadSize(r.Context(), on.name, id)
		if err != nil {
			fail(err)
			return
		}
		progress(w, on.name, id, size)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		if err := h.store.CancelUpload(r.Context(), on.name, id); err != nil {
			fail(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		chunk, ok := chunkOf(w, r)
		if !ok {
			return
		}
		size, err := h.store.Append(r.Context(), on.name, id, chunk)
		if err != nil {
			fail(err)
			return
		}
		progress(w, on.name, id, size)
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		digest := r.URL.Query().Get("digest")
		if !digestPattern.MatchString(digest) {
			login.Fail(w, http.StatusBadRequest, "DIGEST_INVALID", "the digest parameter must be a sha256 digest")
			return
		}
		chunk, ok := chunkOf(w, r)
		if !ok {
			return
		}
		if err := h.store.FinishUpload(r.Context(), on.name, id, digest, chunk); err != nil {
			fail(err)
			return
		}
		created(w, "/v2/"+on.name+"/blobs/"+digest, digest)
	}
}

// chunkOf returns the body of a request as a chunk, or answers it when its
// Content-Range is wrong. The offset is checked later.
func chunkOf(w http.ResponseWriter, r *http.Request) (store.Chunk, bool) {
	chunk := store.Chunk{Start: -1, Size: r.ContentLength, Reader: incoming(w, r)}
	header := r.Header.Get("Content-Range")
	if header == "" {
		return chunk, true
	}
	match := contentRange.FindStringSubmatch(header)
	if match == nil {
		login.Fail(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "Content-Range must be two offsets, such as 0-1023")
		return chunk, false
	}
	// Eighteen digits always fit.
	start, _ := strconv.ParseInt(match[1], 10, 64)
	end, _ := strconv.ParseInt(match[2], 10, 64)
	size := end - start + 1
	if size < 1 || chunk.Size >= 0 && chunk.Size != size {
		login.Fail(w, http.StatusBadRequest, "SIZE_INVALID", "Content-Range does not match the length of the body")
		return chunk, false
	}
	if chunk.Size < 0 {
		chunk.Reader = &exactly{chunk.Reader, size}
	}
	chunk.Start, chunk.Size = start, size
	return chunk, true
}

// exactly fails unless its reader gives n bytes.
type exactly struct {
	io.Reader
	n int64
}

func (e *exactly) Read(p []byte) (int, error) {
	n, err := e.Reader.Read(p)
	e.n -= int64(n)
	if e.n < 0 || errors.Is(err, io.EOF) && e.n > 0 {
		return n, errors.New("the body does not have the length Content-Range says")
	}
	return n, err
}

// incoming returns the body of a request, whose client may take as long as it
// needs while bytes keep coming. The server sets a short limit for all others.
func incoming(w http.ResponseWriter, r *http.Request) io.Reader {
	body := &patient{r.Body, http.NewResponseController(w)}
	body.limit(time.Time{})
	return body
}

type patient struct {
	io.Reader
	conn *http.ResponseController
}

// limit fails only where there is no connection to time.
func (p *patient) limit(deadline time.Time) { _ = p.conn.SetReadDeadline(deadline) }

func (p *patient) Read(b []byte) (int, error) {
	p.limit(time.Now().Add(idleTimeout))
	n, err := p.Reader.Read(b)
	// Off again, since larder may take longer to store the bytes. After the
	// end a deadline would also end the request, as if the client had left.
	p.limit(time.Time{})
	return n, err
}

func (h handler) tags(w http.ResponseWriter, r *http.Request, on target) {
	query, limit := r.URL.Query(), maxTags
	if n := query.Get("n"); n != "" {
		asked, err := strconv.Atoi(n)
		if err != nil || asked < 0 {
			login.Fail(w, http.StatusBadRequest, "UNSUPPORTED", "n must be a number")
			return
		}
		limit = min(asked, maxTags)
	}
	last := query.Get("last")
	if last != "" && !tagPattern.MatchString(last) {
		login.Fail(w, http.StatusBadRequest, "UNSUPPORTED", "last must be a tag")
		return
	}
	// One more tells whether there is another page.
	tags, err := h.store.Tags(r.Context(), on.name, last, limit+1)
	if err != nil {
		refuse(w, r, err, "NAME_UNKNOWN")
		return
	}
	if len(tags) > limit {
		tags = tags[:limit]
		if limit > 0 {
			next := url.Values{"n": {strconv.Itoa(limit)}, "last": {tags[limit-1]}}
			w.Header().Set("Link", "</v2/"+on.name+"/tags/list?"+next.Encode()+`>; rel="next"`)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	// Never null, which some clients cannot read.
	_ = json.NewEncoder(w).Encode(map[string]any{"name": on.name, "tags": append([]string{}, tags...)})
}

func (h handler) referrers(w http.ResponseWriter, r *http.Request, on target) {
	artifactType := r.URL.Query().Get("artifactType")
	found, err := h.reg.Referrers(r.Context(), on.name, on.reference, artifactType)
	if err != nil {
		refuse(w, r, err, "")
		return
	}
	const index = "application/vnd.oci.image.index.v1+json"
	w.Header().Set("Content-Type", index)
	if artifactType != "" {
		w.Header().Set("Oci-Filters-Applied", "artifactType")
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 2, "mediaType": index, "manifests": found})
}

// refuse answers a request for a hosted repository that failed. unknown is the
// code for something that is not there.
func refuse(w http.ResponseWriter, r *http.Request, err error, unknown string) {
	info := telemetry.Describe(r.Context())
	info.Err = err
	_, source := errors.AsType[*store.SourceError](err)
	left := r.Context().Err() != nil
	switch {
	// What the store reports comes before the client's leaving: a client gives
	// up on a server that fails, and that is still the server's failure.
	case left && (source || errors.Is(err, context.Canceled)):
		info.Outcome = telemetry.OutcomeClientError
		w.WriteHeader(telemetry.StatusClientGone)
	case source && errors.Is(err, os.ErrDeadlineExceeded):
		login.Fail(w, http.StatusRequestTimeout, "BLOB_UPLOAD_INVALID", "the body stopped arriving")
	case source:
		login.Fail(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "the body could not be read to its end")
	case errors.Is(err, store.ErrDamaged):
		info.Outcome = telemetry.OutcomeServerError
		login.Fail(w, http.StatusInternalServerError, "UNKNOWN", "the stored copy is damaged; larder's log has the cause")
	case unavailable(w, info, err):
	case errors.Is(err, store.ErrNotFound):
		login.Fail(w, http.StatusNotFound, unknown, "larder does not have it")
	case errors.Is(err, store.ErrDigestMismatch):
		login.Fail(w, http.StatusBadRequest, "DIGEST_INVALID", store.ErrDigestMismatch.Error())
	case errors.Is(err, store.ErrMissingReference):
		login.Fail(w, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", err.Error())
	case errors.Is(err, registry.ErrInvalidManifest):
		login.Fail(w, http.StatusBadRequest, "MANIFEST_INVALID", err.Error())
	default:
		info.Outcome = telemetry.OutcomeServerError
		login.Fail(w, http.StatusInternalServerError, "UNKNOWN", "larder failed; its log has the cause")
	}
}

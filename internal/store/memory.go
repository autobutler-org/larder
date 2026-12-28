package store

import (
	"container/list"
	"sync"
)

const (
	// maxKept is the most bytes of an object that is kept in memory, and
	// maxMemory of all of them.
	maxKept   = 64 << 10
	maxMemory = 32 << 20
	// keptOverhead is about what an entry takes besides its bytes.
	keptOverhead = 256
)

// memory keeps the plaintext of small objects, those used last. It saves the
// request to the bucket and is no source of what may be served: its reader has
// checked the object's row first. No object changes under its name, so nothing
// in it goes stale, and a server without it reads the bucket.
type memory struct {
	mu   sync.Mutex
	left int
	// recent has the *kept, the one used last in front.
	recent *list.List
	byName map[string]*list.Element
}

type kept struct {
	name    string
	content []byte
}

func newMemory(size int) *memory {
	return &memory{left: size, recent: list.New(), byName: map[string]*list.Element{}}
}

// get returns an object's plaintext, which nobody may change.
func (m *memory) get(name string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.byName[name]
	if !ok {
		return nil, false
	}
	m.recent.MoveToFront(e)
	return e.Value.(*kept).content, true
}

// put keeps an object's plaintext, and drops what was not used for longest.
func (m *memory) put(name string, content []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byName[name]; ok {
		return
	}
	m.byName[name] = m.recent.PushFront(&kept{name, content})
	m.left -= len(content) + keptOverhead
	for m.left < 0 {
		last := m.recent.Remove(m.recent.Back()).(*kept)
		delete(m.byName, last.name)
		m.left += len(last.content) + keptOverhead
	}
}

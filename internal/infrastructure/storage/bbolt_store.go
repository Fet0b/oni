package storage

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Fet0b/anjo/internal/domain"
)

const (
	// DefaultMaxPendingAlerts limita o tamanho da fila offline no disco da estação
	// para impedir exaustão de armazenamento caso o C2 fique fora por dias.
	DefaultMaxPendingAlerts = 10000
)

var (
	bucketAlertsOutbox = []byte("alerts_outbox")
	bucketPolicyCache  = []byte("policy_cache")
	keyActivePolicy    = []byte("active_policy")
)

// BBoltStore implementa domain.AlertOutbox e domain.LocalPolicyStore sobre
// um único banco embarcado transacional bbolt (100% Go puro, zero CGO).
type BBoltStore struct {
	db         *bolt.DB
	maxPending int
}

// OpenBBoltStore abre (ou cria) o arquivo bbolt garantindo os buckets obrigatórios.
func OpenBBoltStore(path string, maxPending int) (*BBoltStore, error) {
	if path == "" {
		return nil, errors.New("bbolt state db path must not be empty")
	}
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingAlerts
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create state db directory: %w", err)
	}

	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt store %q: %w", path, err)
	}

	// Inicializa os dois buckets em uma única transação ACID de escrita.
	if err := db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketAlertsOutbox); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketPolicyCache); err != nil {
			return err
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize bbolt buckets: %w", err)
	}

	return &BBoltStore{
		db:         db,
		maxPending: maxPending,
	}, nil
}

// Close fecha o arquivo bbolt liberando o lock de arquivo do sistema operacional.
func (s *BBoltStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Append persiste um alerta já mascarado na fila FIFO store-and-forward.
// Utiliza chaves uint64 codificadas em Big-Endian porque o cursor B+Tree do bbolt
// ordena chaves lexicograficamente byte a byte (garantindo FIFO real > 255 eventos).
func (s *BBoltStore) Append(alert domain.SecurityAlert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal security alert: %w", err)
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAlertsOutbox)
		if b == nil {
			return errors.New("alerts_outbox bucket missing")
		}

		// Se atingir o teto configurado (overflow extremo), descarta os registros
		// mais antigos pelo início do cursor para proteger o disco do endpoint.
		stats := b.Stats()
		for stats.KeyN >= s.maxPending {
			c := b.Cursor()
			k, _ := c.First()
			if k == nil {
				break
			}
			if err := b.Delete(k); err != nil {
				return fmt.Errorf("evict oldest outbox item: %w", err)
			}
			stats.KeyN--
		}

		seq, err := b.NextSequence()
		if err != nil {
			return fmt.Errorf("allocate outbox sequence: %w", err)
		}
		if err := b.Put(encodeSeq(seq), payload); err != nil {
			return fmt.Errorf("write outbox alert: %w", err)
		}
		return nil
	})
}

// PeekBatch lê até `limit` alertas pendentes em ordem estritamente FIFO sem removê-los.
func (s *BBoltStore) PeekBatch(limit int) ([]domain.OutboxItem, error) {
	if limit <= 0 {
		limit = 50
	}

	var items []domain.OutboxItem
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAlertsOutbox)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(items) < limit; k, v = c.Next() {
			if len(k) != 8 {
				continue
			}
			var alert domain.SecurityAlert
			if err := json.Unmarshal(v, &alert); err != nil {
				return fmt.Errorf("decode outbox alert seq %d: %w", decodeSeq(k), err)
			}
			items = append(items, domain.OutboxItem{
				Seq:   decodeSeq(k),
				Alert: alert,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

// Acknowledge remove imediatamente o item da fila local após HTTP 202 Accepted do C2.
func (s *BBoltStore) Acknowledge(seq uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAlertsOutbox)
		if b == nil {
			return nil
		}
		return b.Delete(encodeSeq(seq))
	})
}

// PendingCount informa quantos alertas ainda aguardam confirmação do C2.
func (s *BBoltStore) PendingCount() (int, error) {
	var count int
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAlertsOutbox)
		if b == nil {
			return nil
		}
		count = b.Stats().KeyN
		return nil
	})
	return count, err
}

// SaveLastValid persiste a última política válida recebida do C2 para sobrevivência a reboots.
func (s *BBoltStore) SaveLastValid(p *domain.Policy) error {
	if p == nil {
		return errors.New("cannot persist nil policy")
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal policy for local cache: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPolicyCache)
		if b == nil {
			return errors.New("policy_cache bucket missing")
		}
		return b.Put(keyActivePolicy, payload)
	})
}

// LoadLastValid carrega e recompila a última política persistida (ou nil, nil se ainda vazia).
func (s *BBoltStore) LoadLastValid() (*domain.Policy, error) {
	var raw []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPolicyCache)
		if b == nil {
			return nil
		}
		val := b.Get(keyActivePolicy)
		if val != nil {
			// Copia os bytes porque slices retornados por bbolt são válidos apenas dentro da tx.
			raw = append([]byte(nil), val...)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return ParsePolicyJSON(raw)
}

func encodeSeq(seq uint64) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, seq)
	return buf
}

func decodeSeq(b []byte) uint64 {
	return binary.BigEndian.Uint64(b)
}

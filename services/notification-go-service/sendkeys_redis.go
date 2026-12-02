package main

import (
	"context"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
)

// digestSendKeyPrefix namespaces digest idempotency keys in the shared Redis.
const digestSendKeyPrefix = "digest:sent:"

// redisSendKeyStore keeps digest send keys outside the process so a restart or
// a second scheduler replica still sees the windows that already went out.
type redisSendKeyStore struct {
	client *redis.Client
}

// newRedisSendKeyStore connects to the Redis named by REDIS_URL and verifies
// it is reachable before the scheduler starts.
func newRedisSendKeyStore(url string) (*redisSendKeyStore, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, err
	}
	return &redisSendKeyStore{client: client}, nil
}

// Reserve claims a window with SET NX. On a Redis error it fails closed: a
// duplicate digest is worse than a delayed one, and the next tick retries.
func (s *redisSendKeyStore) Reserve(key string, ttl time.Duration) bool {
	ok, err := s.client.SetNX(context.Background(), digestSendKeyPrefix+key, "pending", ttl).Result()
	if err != nil {
		log.Printf("Digest send-key reservation failed, skipping this window: %v", err)
		return false
	}
	return ok
}

func (s *redisSendKeyStore) Mark(key string, ttl time.Duration) {
	if err := s.client.Set(context.Background(), digestSendKeyPrefix+key, "sent", ttl).Err(); err != nil {
		log.Printf("Failed to persist digest send key: %v", err)
	}
}

func (s *redisSendKeyStore) Release(key string) {
	if err := s.client.Del(context.Background(), digestSendKeyPrefix+key).Err(); err != nil {
		log.Printf("Failed to release digest send key: %v", err)
	}
}

func (s *redisSendKeyStore) Has(key string) bool {
	n, err := s.client.Exists(context.Background(), digestSendKeyPrefix+key).Result()
	if err != nil {
		// Fail closed for the same reason as Reserve.
		log.Printf("Digest send-key lookup failed, treating the window as sent: %v", err)
		return true
	}
	return n > 0
}

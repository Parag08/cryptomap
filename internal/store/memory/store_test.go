package memory_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
	"github.com/Parag08/cryptomap/internal/store/storetest"
)

func TestStoreConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) (store.Store, uuid.UUID, uuid.UUID) {
		return memory.New(), uuid.New(), uuid.New()
	})
}

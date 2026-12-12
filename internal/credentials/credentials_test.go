package credentials_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/credentials"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

type stubAuthorizer struct {
	pool   pools.Pool
	member pools.PoolMember
	dev    devices.Device
	err    error
}

func (s stubAuthorizer) AuthorizeDeviceMember(_ context.Context, _, _, _ uuid.UUID) (pools.Pool, pools.PoolMember, devices.Device, error) {
	return s.pool, s.member, s.dev, s.err
}

type memStore struct {
	saved []credentials.Claims
}

func (m *memStore) SaveMetadata(_ context.Context, c credentials.Claims) error {
	m.saved = append(m.saved, c)
	return nil
}

func TestCredentialSigningAndValidation(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key1: %v", err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key2: %v", err)
	}

	userID := uuid.New()
	poolID := uuid.New()
	deviceID := uuid.New()

	store := &memStore{}
	signer, err := credentials.NewSigner(priv1, []ed25519.PublicKey{pub2}, 1*time.Hour, stubAuthorizer{
		pool:   pools.Pool{ID: poolID, OwnerUserID: userID},
		member: pools.PoolMember{PoolID: poolID, DeviceID: deviceID, UserID: userID, Role: pools.RoleWorker, Status: pools.StatusActive},
		dev:    devices.Device{ID: deviceID, UserID: userID, PublicKey: "ed25519:testpubkey123456"},
	}, store)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	issued, err := signer.Issue(context.Background(), userID, poolID, deviceID)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if len(store.saved) != 1 || store.saved[0].CredentialID != issued.Claims.CredentialID {
		t.Fatalf("expected credential metadata to be persisted")
	}

	validator, err := credentials.NewValidator(pub1, pub2)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	// Valid verification.
	verified, err := validator.Verify(issued.Token, time.Now().UTC())
	if err != nil {
		t.Fatalf("Verify valid credential failed: %v", err)
	}
	if verified.PoolID != poolID || verified.DeviceID != deviceID || verified.Role != pools.RoleWorker {
		t.Fatalf("unexpected verified claims: %+v", verified)
	}

	// Tampered signature rejected.
	parts := strings.Split(issued.Token, ".")
	tampered := parts[0] + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := validator.Verify(tampered, time.Now().UTC()); !errors.Is(err, credentials.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Expired credential rejected.
	if _, err := validator.Verify(issued.Token, issued.Claims.ExpiresAt.Add(time.Minute)); !errors.Is(err, credentials.ErrExpiredCredential) {
		t.Fatalf("expected ErrExpiredCredential, got %v", err)
	}

	// Unauthorized device denied credential issuance.
	deniedSigner, _ := credentials.NewSigner(priv1, nil, time.Hour, stubAuthorizer{err: pools.ErrMembershipInactive}, nil)
	if _, err := deniedSigner.Issue(context.Background(), userID, poolID, deviceID); !errors.Is(err, pools.ErrMembershipInactive) {
		t.Fatalf("expected ErrMembershipInactive, got %v", err)
	}
}

// Package eventhubpipeline reads Azure diagnostic envelopes once per Event
// Hubs partition and dispatches them through the existing category mappers.
package eventhubpipeline

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/messaging/azeventhubs/v2"
)

// Hub identifies a single-tenant feed. ConnectionStringFile is optional and
// holds a Listen-only connection string; otherwise the tenant credential is used.
type Hub struct {
	Namespace            string
	Name                 string
	ConsumerGroup        string
	ConnectionStringFile string
}

func (h Hub) checkpointKey() string {
	return strings.ToLower(h.Namespace) + "\x00" + strings.ToLower(h.Name) + "\x00" + h.ConsumerGroup
}

// ValidateCredential checks the local secret mount and SDK arguments without
// opening a connection. It deliberately returns no raw Azure or file errors.
func (h Hub) ValidateCredential(cred azcore.TokenCredential) error {
	client, err := h.open(cred)
	if err != nil {
		return err
	}
	return closeConsumer(client)
}

func (h Hub) open(cred azcore.TokenCredential) (*azeventhubs.ConsumerClient, error) {
	// The SDK's opt-in global logger writes raw auth and AMQP errors to stderr
	// outside the application's redaction boundary. Do not start a reader in
	// that mode; changing global logging here would affect unrelated clients.
	if os.Getenv("AZURE_SDK_GO_LOGGING") == "all" {
		return nil, errors.New("event hub: disable raw Azure SDK logging before using this reader")
	}
	if h.ConnectionStringFile == "" {
		client, err := azeventhubs.NewConsumerClient(h.Namespace, h.Name, h.ConsumerGroup, cred, nil)
		if err != nil {
			return nil, errors.New("event hub: cannot construct Entra receiver")
		}
		return client, nil
	}
	secret, err := readConnectionString(h.ConnectionStringFile)
	if err != nil {
		return nil, err
	}
	props, err := azeventhubs.ParseConnectionString(secret)
	if err != nil {
		return nil, errors.New("event hub: connection string file has invalid format")
	}
	if !strings.EqualFold(props.FullyQualifiedNamespace, h.Namespace) ||
		(props.EntityPath != nil && !strings.EqualFold(*props.EntityPath, h.Name)) {
		return nil, errors.New("event hub: connection string endpoint or entity does not match the configured hub")
	}
	entity := h.Name
	if props.EntityPath != nil {
		// The SDK requires one name source, not both, for entity-scoped SAS.
		entity = ""
	}
	client, err := azeventhubs.NewConsumerClientFromConnectionString(secret, entity, h.ConsumerGroup, nil)
	if err != nil {
		return nil, errors.New("event hub: cannot construct connection string receiver")
	}
	return client, nil
}

func readConnectionString(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("event hub: connection string file must be a readable regular file")
	}
	f, err := os.Open(path) //nolint:gosec // operator-controlled mounted credential path
	if err != nil {
		return "", errors.New("event hub: cannot open connection string file")
	}
	defer f.Close()
	const limit = 8 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", errors.New("event hub: cannot read connection string file or it exceeds 8 KiB")
	}
	return strings.TrimSpace(string(data)), nil
}

func safeError(operation string, err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var hubErr *azeventhubs.Error
	if errors.As(err, &hubErr) && hubErr.Code == azeventhubs.ErrorCodeUnauthorizedAccess {
		return errors.New("event hub: " + operation + " denied; check Azure Event Hubs Data Receiver or the Listen policy")
	}
	return errors.New("event hub: " + operation + " failed")
}

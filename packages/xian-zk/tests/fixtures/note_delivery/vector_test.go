// Independent interoperability fixture. Run "go test vector_test.go" with Go 1.27.4.
// Set XIAN_REGENERATE_NOTE_VECTOR=1 only to regenerate the public fixture.
package notedelivery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"testing/cryptotest"
)

type message struct {
	OutputIndex byte   `json:"output_index"`
	Chain       string `json:"chain_id"`
	Asset       string `json:"asset_id"`
	Commitment  string `json:"commitment"`
	Plaintext   string `json:"plaintext"`
}

type vector struct {
	Seeds   []string `json:"seeds"`
	Public  []string `json:"public_keys"`
	Payload string   `json:"payload"`
}

func TestIndependentPacket(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 865)
	var note message
	input, err := os.ReadFile("message.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(input, &note); err != nil {
		t.Fatal(err)
	}
	field := func(s string) []byte {
		v, err := hex.DecodeString(s[2:])
		if err != nil || len(v) != 32 {
			t.Fatal("invalid fixture field")
		}
		return v
	}
	header := []byte{'X', 'N', 'D', 3, 2}
	nonce, dek := bytes.Repeat([]byte{0x19}, 12), bytes.Repeat([]byte{0xbd}, 32)
	ctx := bytes.Join([][]byte{[]byte("XIAN-NOTE-DELIVERY\x00"), header, {byte(len(note.Chain))}, []byte(note.Chain), field(note.Asset), field(note.Commitment), {note.OutputIndex}}, nil)
	var out vector
	var slots []byte
	for i := 0; i < 2; i++ {
		seed := bytes.Repeat([]byte{byte(i + 1)}, 64)
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := hpke.NewMLKEMPublicKey(key.EncapsulationKey())
		if err != nil {
			t.Fatal(err)
		}
		info := bytes.Join([][]byte{ctx, {'K', byte(i)}}, nil)
		slot, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, dek)
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, slot...)
		out.Seeds = append(out.Seeds, hex.EncodeToString(seed))
		out.Public = append(out.Public, hex.EncodeToString(pub.Bytes()))
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	body := aead.Seal(nil, nonce, []byte(note.Plaintext), bytes.Join([][]byte{ctx, nonce, slots}, nil))
	out.Payload = "0x" + hex.EncodeToString(bytes.Join([][]byte{header, nonce, slots, body}, nil))
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if os.Getenv("XIAN_REGENERATE_NOTE_VECTOR") == "1" {
		if err := os.WriteFile("vector.json", data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile("vector.json")
	if err != nil || !bytes.Equal(expected, data) {
		t.Fatal("deterministic vector mismatch", err)
	}
}

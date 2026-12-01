package deviceauth

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
)

// decodeFirstJSON retains Decoder.Decode's one-value stream boundary and
// value-relative semantic error offsets without an active legacy decoder.
func decodeFirstJSON(r io.Reader, target any) error {
	dec := jsontext.NewDecoder(r, jsonv1.DefaultOptionsV1())
	var raw jsonv1.RawMessage
	if err := json.UnmarshalDecode(dec, &raw, jsonv1.DefaultOptionsV1()); err != nil {
		// Match Decode's final exact-message mapping after legacy conversion.
		// Wrapped reader errors retain their context rather than matching by cause.
		if err.Error() == "unexpected end of JSON input" {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return json.Unmarshal(raw, target, jsonv1.DefaultOptionsV1())
}

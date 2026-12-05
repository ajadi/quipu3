package unigram

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/rivo/uniseg"
)

// Portions of the SentencePiece precompiled charsmap implementation in this
// file derive from github.com/trengrj/go-potion v0.1.2, Copyright (c) 2026
// John Trengrove, MIT licensed. See NOTICE.md.
//
// precompiled replays the SentencePiece character normalization program used
// by the pinned BGE-M3 tokenizer. The blob is a Darts double-array trie
// followed by a NUL-delimited replacement pool:
// [u32 little-endian trie-byte-size][u32 little-endian trie units][pool].
type precompiled struct {
	trie       []uint32
	normalized string
}

func newPrecompiled(charsmapBase64 string) (*precompiled, error) {
	blob, err := base64.StdEncoding.DecodeString(charsmapBase64)
	if err != nil {
		return nil, fmt.Errorf("decode precompiled charsmap: %w", err)
	}
	if len(blob) < 8 {
		return nil, fmt.Errorf("precompiled charsmap too short: %d bytes", len(blob))
	}
	trieSize := binary.LittleEndian.Uint32(blob[:4])
	if trieSize < 4 || trieSize%4 != 0 {
		return nil, fmt.Errorf("precompiled charsmap has invalid trie size %d", trieSize)
	}
	if uint64(4)+uint64(trieSize) > uint64(len(blob)) {
		return nil, fmt.Errorf("precompiled charsmap trie size %d exceeds blob size %d", trieSize, len(blob))
	}
	trie := make([]uint32, trieSize/4)
	for i := range trie {
		trie[i] = binary.LittleEndian.Uint32(blob[4+i*4:])
	}
	return &precompiled{trie: trie, normalized: string(blob[4+trieSize:])}, nil
}

// These accessors are bit-for-bit the Darts double-array encoding used by
// SentencePiece and Hugging Face's precompiled normalizer.
func unitHasLeaf(unit uint32) bool  { return (unit>>8)&1 == 1 }
func unitValue(unit uint32) uint32  { return unit & ((1 << 31) - 1) }
func unitLabel(unit uint32) uint32  { return unit & ((1 << 31) | 0xff) }
func unitOffset(unit uint32) uint32 { return (unit >> 10) << ((unit & (1 << 9)) >> 6) }

func (p *precompiled) firstPrefixMatch(key string) (uint32, bool) {
	if len(p.trie) == 0 {
		return 0, false
	}
	nodePosition := uint32(0)
	unit := p.trie[0]
	nodePosition ^= unitOffset(unit)
	for i := 0; i < len(key); i++ {
		character := key[i]
		if character == 0 {
			break
		}
		nodePosition ^= uint32(character)
		if uint64(nodePosition) >= uint64(len(p.trie)) {
			return 0, false
		}
		unit = p.trie[nodePosition]
		if unitLabel(unit) != uint32(character) {
			return 0, false
		}
		nodePosition ^= unitOffset(unit)
		if unitHasLeaf(unit) {
			if uint64(nodePosition) >= uint64(len(p.trie)) {
				return 0, false
			}
			return unitValue(p.trie[nodePosition]), true
		}
	}
	return 0, false
}

func (p *precompiled) transform(chunk string) (string, bool) {
	index, ok := p.firstPrefixMatch(chunk)
	if !ok || uint64(index) > uint64(len(p.normalized)) {
		return "", false
	}
	start := int(index)
	if end := strings.IndexByte(p.normalized[start:], 0); end >= 0 {
		return p.normalized[start : start+end], true
	}
	return p.normalized[start:], true
}

// normalize preserves the SentencePiece algorithm's grapheme-cluster rule:
// use a mapping for a whole short cluster when present, otherwise normalize
// each rune. This is necessary for canonical-decomposition cases such as
// Hangul and Japanese kana to match the reference tokenizer.
func (p *precompiled) normalize(original string) string {
	var output strings.Builder
	output.Grow(len(original))

	state := -1
	remainder := original
	for len(remainder) > 0 {
		grapheme, tail, _, nextState := uniseg.FirstGraphemeClusterInString(remainder, state)
		remainder, state = tail, nextState
		if len(grapheme) < 6 {
			if replacement, ok := p.transform(grapheme); ok {
				output.WriteString(replacement)
				continue
			}
		}
		for offset := 0; offset < len(grapheme); {
			_, width := utf8.DecodeRuneInString(grapheme[offset:])
			part := grapheme[offset : offset+width]
			if replacement, ok := p.transform(part); ok {
				output.WriteString(replacement)
			} else {
				output.WriteString(part)
			}
			offset += width
		}
	}
	return output.String()
}

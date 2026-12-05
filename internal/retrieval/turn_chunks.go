package retrieval

import (
	"errors"
	"sort"
	"unicode"
	"unicode/utf8"
)

// DialogueTurn holds the original role and text of a single turn.
type DialogueTurn struct {
	Role    string
	Content string
}

// DialogueChunk contains a slice of the rendered dialogue. StartRune and
// EndRune are zero-based, half-open Unicode code point offsets. Rendering
// joins "role: content" turns with one LF and adds no terminal separator.
type DialogueChunk struct {
	Text      string
	StartRune int
	EndRune   int
}

// ChunkDialogue prefers whole turns. For an overlong turn it looks in the
// latter half of the available new text for a paragraph, sentence, or
// whitespace boundary, in that order. A hard split falls on a rune boundary.
// Overlap can include a suffix of the previous chunk. It is reduced when
// necessary to keep a whole turn intact or advance the start offset.
func ChunkDialogue(turns []DialogueTurn, maxRunes, overlapRunes int) ([]DialogueChunk, error) {
	if maxRunes <= 0 || overlapRunes < 0 || overlapRunes > maxRunes/4 {
		return nil, errors.New("dialogue chunk size must be positive and overlap must be between zero and a quarter of it")
	}
	text, spans, err := renderDialogue(turns)
	if err != nil {
		return nil, err
	}

	var chunks []DialogueChunk
	for fresh, previousStart := 0, -1; fresh < len(text); {
		start := max(fresh-overlapRunes, previousStart+1)
		limit := start + min(maxRunes, len(text)-start)
		fitting := sort.Search(len(spans), func(i int) bool { return spans[i].end > limit })
		var end int
		switch {
		case fitting > 0 && spans[fitting-1].end > fresh:
			end = spans[fitting-1].end
		case fitting < len(spans) && spans[fitting].end-fresh <= maxRunes:
			end = spans[fitting].end
			start = end - maxRunes
		default:
			end = dialogueSplitPoint(text, spans[fitting].contentStart, fresh, limit)
		}
		chunks = append(chunks, DialogueChunk{
			Text: string(text[start:end]), StartRune: start, EndRune: end,
		})
		fresh, previousStart = end, start
	}
	return chunks, nil
}

type dialogueSpan struct{ contentStart, end int }

func renderDialogue(turns []DialogueTurn) ([]rune, []dialogueSpan, error) {
	var text []rune
	spans := make([]dialogueSpan, 0, len(turns))
	for i, turn := range turns {
		if !utf8.ValidString(turn.Role) || !utf8.ValidString(turn.Content) {
			return nil, nil, errors.New("dialogue turn contains invalid UTF-8")
		}
		text = append(text, []rune(turn.Role)...)
		text = append(text, ':', ' ')
		contentStart := len(text)
		text = append(text, []rune(turn.Content)...)
		if i+1 < len(turns) {
			text = append(text, '\n')
		}
		spans = append(spans, dialogueSpan{contentStart: contentStart, end: len(text)})
	}
	return text, spans, nil
}

func dialogueSplitPoint(text []rune, contentStart, fresh, limit int) int {
	minimum := max(contentStart+1, fresh+(limit-fresh)/2+1)
	var paragraph, sentence, whitespace int
	afterBreak := false
	for i := fresh; i < limit; i++ {
		r := text[i]
		end := i + 1
		space := unicode.IsSpace(r)
		lineBreak := r == '\n' || r == '\r' && (end == len(text) || text[end] != '\n')
		if end >= minimum {
			if (lineBreak && afterBreak) || r == '\u2029' {
				paragraph = end
			}
			if dialogueSentenceEnd(text, i) {
				sentence = end
			}
			if space && !(r == '\r' && end < len(text) && text[end] == '\n') {
				whitespace = end
			}
		}
		switch {
		case lineBreak:
			afterBreak = true
		case !space:
			afterBreak = false
		}
	}
	for _, end := range [...]int{paragraph, sentence, whitespace} {
		if end != 0 {
			return end
		}
	}
	if limit-fresh > 1 && limit < len(text) && text[limit-1] == '\r' && text[limit] == '\n' {
		return limit - 1
	}
	return limit
}

func dialogueSentenceEnd(text []rune, index int) bool {
	switch text[index] {
	case '。', '！', '？', '…':
		return true
	case '.', '!', '?':
		next := index + 1
		return next == len(text) || unicode.IsSpace(text[next])
	default:
		return false
	}
}

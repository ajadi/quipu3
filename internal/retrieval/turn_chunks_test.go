package retrieval

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestChunkDialogueWholeTurnsAndExactOffsets(t *testing.T) {
	turns := []DialogueTurn{
		{Role: "user", Content: "  alpha  "},
		{Role: "tool", Content: "β\r\n"},
		{Role: "assistant", Content: "🙂"},
	}
	want := "user:   alpha  \ntool: β\r\n\nassistant: 🙂"
	chunks, err := ChunkDialogue(turns, 26, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 2 || chunks[0].Text != "user:   alpha  \ntool: β\r\n\n" || chunks[1].Text != "assistant: 🙂" {
		t.Fatalf("did not keep whole turns: %#v", chunks)
	}
	checkDialogueCoverage(t, chunks, want, 26, 0)
}

func TestChunkDialogueOverlongBoundaryPriority(t *testing.T) {
	cases := []struct {
		name, content, wantFirst string
		limit                    int
	}{
		{"paragraph", "alpha beta.\r\n \r\nMore. Trailing words", "user: alpha beta.\r\n \r\n", 29},
		{"sentence", "alpha beta. gamma delta remains", "user: alpha beta.", 26},
		{"wide punctuation", "甲甲甲甲甲甲。乙乙乙乙乙乙乙乙", "user: 甲甲甲甲甲甲。", 17},
		{"whitespace", "alpha beta gamma delta remains", "user: alpha beta ", 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			turns := []DialogueTurn{{Role: "user", Content: tc.content}}
			chunks, err := ChunkDialogue(turns, tc.limit, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(chunks) < 2 || chunks[0].Text != tc.wantFirst {
				t.Fatalf("first chunk = %q, want %q", chunks[0].Text, tc.wantFirst)
			}
			checkDialogueCoverage(t, chunks, "user: "+tc.content, tc.limit, 0)
		})
	}
}

func TestChunkDialogueBoundedOverlapAndUnicodeFallback(t *testing.T) {
	content := strings.Repeat("界🙂שe\u0301", 27)
	turns := []DialogueTurn{{Role: "tool", Content: content}}
	got, err := ChunkDialogue(turns, 12, 3)
	if err != nil {
		t.Fatal(err)
	}
	checkDialogueCoverage(t, got, "tool: "+content, 12, 3)
	for i, chunk := range got[:len(got)-1] {
		if chunk.EndRune-chunk.StartRune != 12 {
			t.Errorf("unbroken chunk %d used fewer runes than its bound: %#v", i, chunk)
		}
		if i > 0 && got[i-1].EndRune-chunk.StartRune != 3 {
			t.Errorf("overlap is not three runes at chunk %d", i)
		}
	}
	again, err := ChunkDialogue(turns, 12, 3)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("nondeterministic output: %#v, %v", again, err)
	}
}

func TestChunkDialogueReducesOverlapToKeepWholeTurn(t *testing.T) {
	turns := []DialogueTurn{
		{Role: "user", Content: "0123456789"},
		{Role: "assistant", Content: "0123456789"},
	}
	got, err := ChunkDialogue(turns, 23, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Text != "9\nassistant: 0123456789" || got[0].EndRune-got[1].StartRune != 2 {
		t.Fatalf("did not trim overlap to keep next turn: %#v", got)
	}
	checkDialogueCoverage(t, got, "user: 0123456789\nassistant: 0123456789", 23, 5)
}

func TestChunkDialogueInvalidLimitsAndEncoding(t *testing.T) {
	for _, args := range [][2]int{{0, 0}, {-1, 0}, {12, -1}, {12, 4}, {3, 1}} {
		if out, err := ChunkDialogue(nil, args[0], args[1]); err == nil || out != nil {
			t.Errorf("accepted invalid size and overlap %v: %#v, %v", args, out, err)
		}
	}
	if out, err := ChunkDialogue([]DialogueTurn{{Role: "user", Content: "\xff"}}, 12, 0); err == nil || out != nil {
		t.Errorf("accepted invalid input encoding: %#v, %v", out, err)
	}
	if out, err := ChunkDialogue(nil, 1, 0); err != nil || len(out) != 0 {
		t.Errorf("empty input = %#v, %v", out, err)
	}
}

func checkDialogueCoverage(t *testing.T, chunks []DialogueChunk, source string, limit, overlap int) {
	t.Helper()
	input := []rune(source)
	var joined strings.Builder
	fresh, previousStart := 0, -1
	for _, chunk := range chunks {
		start, end := chunk.StartRune, chunk.EndRune
		if start < 0 || start <= previousStart || start > fresh || end <= fresh || end > len(input) ||
			end-start > limit || fresh-start > overlap || !utf8.ValidString(chunk.Text) {
			t.Fatalf("invalid interval [%d,%d), fresh %d, previous start %d", start, end, fresh, previousStart)
		}
		if chunk.Text != string(input[start:end]) {
			t.Fatalf("chunk differs from source at [%d,%d)", start, end)
		}
		joined.WriteString(string([]rune(chunk.Text)[fresh-start:]))
		fresh, previousStart = end, start
	}
	if got := joined.String(); got != source {
		t.Fatalf("rendered text was not preserved: %q", got)
	}
}

func TestChunkDialogueWindowCoverageAtEverySmallLimit(t *testing.T) {
	first, second, third := "三界!\r\n\r\n e\u0301x🚢  ", "", "δ𐍈š。٣٣٣"
	turns := []DialogueTurn{
		{Role: "user", Content: first},
		{Role: "assistant", Content: second},
		{Role: "tool", Content: third},
	}
	rendered := "user: " + first + "\nassistant: " + second + "\ntool: " + third
	for limit := 1; limit <= 34; limit++ {
		for _, overlap := range []int{0, limit / 4} {
			chunks, err := ChunkDialogue(turns, limit, overlap)
			if err != nil {
				t.Fatal(err)
			}
			checkDialogueCoverage(t, chunks, rendered, limit, overlap)
		}
	}
}

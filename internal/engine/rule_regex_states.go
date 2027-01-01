package engine

// An agent reads long text with a lazy DFA of the pattern. The DFA keeps 1 MiB of states and gives up
// on a search that fills them twice. A dry run has no such DFA, so it counts the states a text leads
// the pattern's program through: with no more than maxSureStates the DFA is far from giving up.

import (
	"math/bits"
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

// maxSureStates: a state takes an agent agentStateBytes at most, and it gives up past 2 MiB of them.
const maxSureStates = 256

// instSet is a set of instructions of a rule program, which has at most MaxRuleRegexProgram.
type instSet [MaxRuleRegexProgram / 64]uint64

func (s *instSet) add(pc uint32) bool {
	bit := uint64(1) << (pc % 64)
	if s[pc/64]&bit != 0 {
		return false
	}
	s[pc/64] |= bit
	return true
}

// step follows the threads waiting in from, and one that starts here, under the assertions of cond. It
// reports a match, or else the instructions that wait once next is read.
func step(prog *syntax.Prog, from instSet, cond syntax.EmptyOp, next rune) (matched bool, to instSet) {
	var done instSet
	stack := []uint32{uint32(prog.Start)} //nolint:gosec // at most MaxRuleRegexProgram
	for i, word := range from {
		for ; word != 0; word &= word - 1 {
			stack = append(stack, uint32(i*64+bits.TrailingZeros64(word))) //nolint:gosec // as above
		}
	}
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !done.add(pc) {
			continue
		}
		switch inst := &prog.Inst[pc]; inst.Op {
		case syntax.InstMatch:
			return true, to
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.Out, inst.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, inst.Out)
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(inst.Arg)&^cond == 0 { //nolint:gosec // the Arg of this op is an EmptyOp
				stack = append(stack, inst.Out)
			}
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if next >= 0 && inst.MatchRune(next) {
				to.add(inst.Out)
			}
		}
	}
	return false, to
}

// hasNoLazyDFA reports a pattern an agent has no lazy DFA for: it has \B and can match no text.
func hasNoLazyDFA(prog *syntax.Prog) bool {
	empty, _ := step(prog, instSet{}, ^syntax.EmptyOp(0), -1)
	return empty && slices.ContainsFunc(prog.Inst, func(i syntax.Inst) bool {
		return i.Op == syntax.InstEmptyWidth && syntax.EmptyOp(i.Arg)&syntax.EmptyNoWordBoundary != 0 //nolint:gosec // as above
	})
}

// dfaState tells one state of a lazy DFA from another: what waits for the next rune and what stood
// before it. from is set for a rune of several bytes, which passes further states inside it.
type dfaState struct {
	to, from instSet
	before   byte
}

// dfaRead is what a dry run has read with the lazy DFA of one pattern.
type dfaRead struct {
	prog   *syntax.Prog
	states map[dfaState]bool
}

// sure reports that the states of every text read so far, s included, stay within maxSureStates.
func (d *dfaRead) sure(s string) bool {
	var at instSet
	var last dfaState
	before := rune(-1)
	for i := 0; i < len(s) && len(d.states) <= maxSureStates; {
		next, width := utf8.DecodeRuneInString(s[i:])
		matched, to := step(d.prog, at, syntax.EmptyOpContext(before, next), next)
		if matched {
			break
		}
		// An assertion sees of the rune before it only whether it is a newline or part of a word.
		state := dfaState{to: to, before: ' '}
		switch {
		case next == '\n':
			state.before = '\n'
		case syntax.IsWordChar(next):
			state.before = 'a'
		}
		if next >= utf8.RuneSelf {
			state.from = at
		}
		if state != last {
			d.states[state], last = true, state
		}
		at, before, i = to, next, i+width
	}
	return len(d.states) <= maxSureStates
}

// lazySure reports that an agent's lazy DFA of pattern does not give up on value, or on a text this dry
// run read with it before: the agent keeps its states from one text to the next. states counts them all.
func (w *DryRunWork) lazySure(pattern, value string) (states int, sure bool) {
	var d *dfaRead
	if w != nil {
		d = w.lazy[pattern]
	}
	if d == nil {
		prog, err := regexProgram(pattern, MaxRuleRegexProgram)
		if err != nil {
			return 0, false
		}
		d = &dfaRead{prog: prog, states: map[dfaState]bool{}}
		if w != nil {
			w.lazy[pattern] = d
		}
	}
	sure = d.sure(value)
	return len(d.states), sure
}

// readLazily notes a text the agent reads with the pattern's lazy DFA, paid from m: its states cost
// from the same budget. Counting them costs a dry run about a second match.
func (ctx *WAFRuleContext) readLazily(m *meter, insts int, pattern, value string) {
	b := ctx.RegexBudget
	if b == nil || b.unsure || !ctx.CPU.pays((insts+16)*len(value)) {
		return
	}
	states, sure := ctx.CPU.lazySure(pattern, value)
	b.unsure = !sure
	m.states += int64(states) * stateByteUnits * agentStateBytes
}

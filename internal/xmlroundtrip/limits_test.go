package xmlroundtrip

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"gotest.tools/v3/assert"
)

func TestValidateRefusesTooManyNamespacesInScope(t *testing.T) {
	var b strings.Builder
	// Two declarations per element, so the depth stays under MaxDepth.
	for i := 0; i <= MaxNamespacesInScope/2; i++ {
		fmt.Fprintf(&b, `<e%d xmlns:p%d="urn:p" xmlns:q%d="urn:q">`, i, i, i)
	}
	assert.Check(t, errors.Is(Validate([]byte(b.String())), ErrTooManyNamespaces))
}

// Declarations repeated on sibling elements, as some IdPs write xmlns:xs and
// xmlns:xsi on every AttributeValue, are never in scope together.
func TestValidateAcceptsRepeatedSiblingNamespaces(t *testing.T) {
	sibling := `<v xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">x</v>`
	assert.NilError(t, Validate([]byte("<r>"+strings.Repeat(sibling, 10*MaxNamespacesInScope)+"</r>")))
}

func TestValidateDepthLimit(t *testing.T) {
	nest := func(n int) []byte { return []byte(strings.Repeat("<a>", n) + strings.Repeat("</a>", n)) }
	assert.NilError(t, Validate(nest(MaxDepth)))
	assert.Check(t, errors.Is(Validate(nest(MaxDepth+1)), ErrTooDeep))
}

// startTag returns an element with n attributes, each written with format
// and its index.
func startTag(format string, n int) []byte {
	var b strings.Builder
	b.WriteString("<r")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, format, i)
	}
	b.WriteString("/>")
	return []byte(b.String())
}

func TestValidateAttributeLimit(t *testing.T) {
	for name, format := range map[string]string{
		"no prefix":              ` a%d=""`,
		"one prefix":             ` p:a%d=""`,
		"a prefix each":          ` p%d:a=""`,
		"a reserved prefix each": ` xml%d:a=""`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.NilError(t, Validate(startTag(format, MaxAttributes)))
			assert.Check(t, errors.Is(Validate(startTag(format, MaxAttributes+1)), ErrTooManyAttributes))
		})
	}

	// Namespace declarations count.
	declared := func(n int) []byte {
		return []byte(strings.Replace(string(startTag(` a%d=""`, n)), "<r", `<r xmlns="urn:r" xmlns:p="urn:p"`, 1))
	}
	assert.NilError(t, Validate(declared(MaxAttributes-2)))
	assert.Check(t, errors.Is(Validate(declared(MaxAttributes-1)), ErrTooManyAttributes))
}

// Checking a start tag took a pass over its attributes for every namespace
// prefix among them, declared or not: 7 s for one element of 24,000
// attributes with a prefix each (288 KB), against 0.03 s for as many with
// one prefix. Such an element is now refused before it is checked.
func TestValidateRefusesManyPrefixedAttributesBeforeCheckingThem(t *testing.T) {
	data := startTag(` p%05d:a=""`, 24000)
	start := time.Now()
	err := Validate(data)
	elapsed := time.Since(start)
	assert.Check(t, errors.Is(err, ErrTooManyAttributes), "%v", err)
	assert.Check(t, elapsed < time.Second, "took %s", elapsed)
}

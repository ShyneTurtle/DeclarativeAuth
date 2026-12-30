package ldapserver

import (
	"errors"
	"strconv"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Matching rules a filter can name explicitly, as in
// (memberOf:1.2.840.113556.1.4.1941:=cn=...).
const (
	oidCaseIgnoreMatch = "2.5.13.2"
	oidCaseExactMatch  = "2.5.13.5"
	oidDNMatch         = "2.5.13.1"
	// Active Directory's: "member of, directly or not", and tests of the bits
	// of a number. memberOf and member always list indirect membership here, so
	// the first one is plain equality.
	oidInChain = "1.2.840.113556.1.4.1941"
	oidBitAnd  = "1.2.840.113556.1.4.803"
	oidBitOr   = "1.2.840.113556.1.4.804"
)

// errUnsupportedFilter is returned for a matching rule this server doesn't
// have: better than silently matching the wrong entries.
var errUnsupportedFilter = errors.New("unsupported filter")

var errMalformedFilter = errors.New("malformed filter")

// filter is a parsed search filter (RFC 4511 §4.5.1.7). Attribute names and
// values are compared ignoring case, as for every attribute served here.
//
// A test on an attribute the entry doesn't have is false, so its negation is
// true. That includes attributes this server has never heard of, for which
// RFC 4511 wants neither to match: applications ship with default filters like
// (!(userAccountControl:1.2.840.113556.1.4.803:=2)), which would find nobody.
type filter interface {
	matches(e entry) bool
}

type (
	andFilter     []filter
	orFilter      []filter
	notFilter     struct{ filter }
	presentFilter struct{ attr string }
	// valueFilter matches an entry with a value of attr that satisfies test.
	valueFilter struct {
		attr string
		test func(value string) bool
	}
	// dnFilter matches an entry whose DN has a component that does, as in
	// (ou:dn:=users).
	dnFilter struct{ valueFilter }
)

func (f andFilter) matches(e entry) bool {
	for _, sub := range f {
		if !sub.matches(e) {
			return false
		}
	}
	return true
}

func (f orFilter) matches(e entry) bool {
	for _, sub := range f {
		if sub.matches(e) {
			return true
		}
	}
	return false
}

func (f notFilter) matches(e entry) bool { return !f.filter.matches(e) }

func (f presentFilter) matches(e entry) bool { return len(attrValues(e.attrs, f.attr)) > 0 }

func (f valueFilter) matches(e entry) bool {
	if f.attr == "" { // only possible with a matching rule: any attribute
		for _, a := range e.attrs {
			if !a.Sensitive && anyValue(a.Values, f.test) {
				return true
			}
		}
		return false
	}
	return anyValue(attrValues(e.attrs, f.attr), f.test)
}

func (f dnFilter) matches(e entry) bool {
	for _, rdn := range splitDN(e.dn) {
		attr, value, _ := strings.Cut(rdn, "=")
		if (f.attr == "" || strings.EqualFold(attr, f.attr)) && f.test(value) {
			return true
		}
	}
	return f.valueFilter.matches(e)
}

func anyValue(values []string, test func(string) bool) bool {
	for _, v := range values {
		if test(v) {
			return true
		}
	}
	return false
}

// parseFilter decodes a filter. How deep and large one can be is limited by
// readMessage.
func parseFilter(p *ber.Packet) (filter, error) {
	switch p.Tag {
	case ldapFilterAnd, ldapFilterOr:
		subs := make([]filter, len(p.Children))
		for i, child := range p.Children {
			sub, err := parseFilter(child)
			if err != nil {
				return nil, err
			}
			subs[i] = sub
		}
		if p.Tag == ldapFilterAnd {
			return andFilter(subs), nil
		}
		return orFilter(subs), nil
	case ldapFilterNot:
		if len(p.Children) != 1 {
			return nil, errMalformedFilter
		}
		sub, err := parseFilter(p.Children[0])
		return notFilter{sub}, err
	case ldapFilterPresent:
		return presentFilter{attr: p.Data.String()}, nil
	case ldapFilterEquality, ldapFilterApprox, ldapFilterGreaterOrEqual, ldapFilterLessOrEqual:
		if len(p.Children) != 2 {
			return nil, errMalformedFilter
		}
		attr, _ := p.Children[0].Value.(string)
		if attr == "" {
			return nil, errMalformedFilter
		}
		value := string(p.Children[1].ByteValue)
		test := equalityTest(attr, value)
		switch p.Tag {
		case ldapFilterGreaterOrEqual:
			test = func(v string) bool { return compareValues(v, value) >= 0 }
		case ldapFilterLessOrEqual:
			test = func(v string) bool { return compareValues(v, value) <= 0 }
		}
		return valueFilter{attr: attr, test: test}, nil
	case ldapFilterSubstrings:
		return parseSubstrings(p)
	case ldapFilterExtensible:
		return parseExtensible(p)
	default:
		return nil, errUnsupportedFilter
	}
}

// The context tags of a filter's choices.
const (
	ldapFilterAnd            = 0
	ldapFilterOr             = 1
	ldapFilterNot            = 2
	ldapFilterEquality       = 3
	ldapFilterSubstrings     = 4
	ldapFilterGreaterOrEqual = 5
	ldapFilterLessOrEqual    = 6
	ldapFilterPresent        = 7
	ldapFilterApprox         = 8
	ldapFilterExtensible     = 9
)

// parseSubstrings decodes a filter such as (cn=Jane*mi*).
func parseSubstrings(p *ber.Packet) (filter, error) {
	if len(p.Children) != 2 || len(p.Children[1].Children) == 0 {
		return nil, errMalformedFilter
	}
	attr, _ := p.Children[0].Value.(string)
	if attr == "" {
		return nil, errMalformedFilter
	}
	var initial, final string
	var middle []string
	parts := p.Children[1].Children
	for i, part := range parts {
		s := strings.ToLower(part.Data.String())
		switch {
		case part.Tag == 0 && i == 0:
			initial = s
		case part.Tag == 1:
			middle = append(middle, s)
		case part.Tag == 2 && i == len(parts)-1:
			final = s
		default:
			return nil, errMalformedFilter
		}
	}
	return valueFilter{attr: attr, test: func(v string) bool {
		rest, ok := strings.CutPrefix(strings.ToLower(v), initial)
		if !ok {
			return false
		}
		if rest, ok = strings.CutSuffix(rest, final); !ok {
			return false
		}
		for _, s := range middle {
			if _, rest, ok = strings.Cut(rest, s); !ok {
				return false
			}
		}
		return true
	}}, nil
}

// parseExtensible decodes a filter that names a matching rule, or that also
// looks at the entry's DN.
func parseExtensible(p *ber.Packet) (filter, error) {
	var rule, attr, value string
	var inDN bool
	for _, c := range p.Children {
		s := c.Data.String()
		switch c.Tag {
		case 1:
			rule = s
		case 2:
			attr = s
		case 3:
			value = s
		case 4:
			inDN = s != "" && s != "\x00"
		}
	}
	f := valueFilter{attr: attr}
	switch rule {
	case "", oidInChain:
		if attr == "" {
			return nil, errMalformedFilter
		}
		f.test = equalityTest(attr, value)
	case oidCaseIgnoreMatch, "caseIgnoreMatch":
		f.test = func(v string) bool { return strings.EqualFold(v, value) }
	case oidCaseExactMatch, "caseExactMatch":
		f.test = func(v string) bool { return v == value }
	case oidDNMatch, "distinguishedNameMatch":
		f.test = func(v string) bool { return dnEqualFold(v, value) }
	case oidBitAnd, oidBitOr:
		mask, err := strconv.ParseInt(value, 10, 64)
		if err != nil || attr == "" {
			return nil, errMalformedFilter
		}
		f.test = func(v string) bool {
			n, err := strconv.ParseInt(v, 10, 64)
			if rule == oidBitAnd {
				return err == nil && n&mask == mask
			}
			return err == nil && n&mask != 0
		}
	default:
		return nil, errUnsupportedFilter
	}
	if inDN {
		return dnFilter{f}, nil
	}
	return f, nil
}

// equalityTest compares with value the way attr calls for: applications don't
// all write DNs with the same spacing.
func equalityTest(attr, value string) func(string) bool {
	switch strings.ToLower(attr) {
	case "member", "memberof", "entrydn", "subschemasubentry":
		return func(v string) bool { return dnEqualFold(v, value) }
	}
	return func(v string) bool { return strings.EqualFold(v, value) }
}

// compareValues orders numbers as such, and anything else alphabetically.
func compareValues(a, b string) int {
	x, errX := strconv.ParseInt(a, 10, 64)
	y, errY := strconv.ParseInt(b, 10, 64)
	if errX != nil || errY != nil {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

func attrValues(attrs []Attribute, name string) []string {
	for _, a := range attrs {
		if strings.EqualFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

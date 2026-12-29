package scim

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// The rules RFC 7643 sets for the values of User attributes: the data types
// of Section 2.3, the multi-valued attributes of Section 2.4 and the
// attribute definitions of Section 4.1.2. checkUser applies them to a User a
// client sent and to the result of a PATCH, so a stored User has gone
// through them.

// checkUserValues puts the values of user into the forms RFC 7643 names and
// refuses a value the RFC rules out.
func checkUserValues(user *User) *SCIMError {
	canonicalizeEmails(user.Emails)
	canonicalizePhoneNumbers(user.PhoneNumbers)
	canonicalizeIMs(user.IMs)

	if user.ProfileURL != "" && !isURIReference(user.ProfileURL) {
		return ErrInvalidValue(fmt.Sprintf("profileUrl %q is not a URI", user.ProfileURL))
	}
	for _, photo := range user.Photos {
		if photo.Value != "" && !isURIReference(photo.Value) {
			return ErrInvalidValue(fmt.Sprintf("photos value %q is not a URI", photo.Value))
		}
	}
	if user.EnterpriseUser != nil && user.EnterpriseUser.Manager != nil {
		if ref := user.EnterpriseUser.Manager.Ref; ref != "" && !isURIReference(ref) {
			return ErrInvalidValue(fmt.Sprintf("manager $ref %q is not a URI", ref))
		}
	}
	for i := range user.Addresses {
		country, scimErr := countryCode(user.Addresses[i].Country)
		if scimErr != nil {
			return scimErr
		}
		user.Addresses[i].Country = country
	}
	for _, certificate := range user.X509Certificates {
		if scimErr := checkCertificate(certificate.Value); scimErr != nil {
			return scimErr
		}
	}

	for name, values := range map[string]*[]MultiValue{
		"emails": &user.Emails, "phoneNumbers": &user.PhoneNumbers, "ims": &user.IMs, "photos": &user.Photos,
		"entitlements": &user.Entitlements, "roles": &user.Roles, "x509Certificates": &user.X509Certificates,
	} {
		*values = withoutRepeats(*values)
		primaries := 0
		for _, value := range *values {
			if value.Primary {
				primaries++
			}
		}
		if scimErr := onePrimaryValue(name, primaries); scimErr != nil {
			return scimErr
		}
	}
	primaries := 0
	for _, address := range user.Addresses {
		if address.Primary {
			primaries++
		}
	}
	return onePrimaryValue("addresses", primaries)
}

// onePrimaryValue refuses a multi-valued attribute with more than one primary
// value. RFC 7643 Section 2.4: 'The primary attribute value "true" MUST
// appear no more than once.'
func onePrimaryValue(attribute string, primaries int) *SCIMError {
	if primaries > 1 {
		return ErrInvalidValue(fmt.Sprintf("%s has %d values with primary true, and at most one value may have it (RFC 7643 Section 2.4)", attribute, primaries))
	}
	return nil
}

// withoutRepeats drops a value whose type and value repeat an earlier one.
// RFC 7643 Section 2.4: service providers "SHOULD NOT return the same (type,
// value) combination more than once per attribute, as this complicates
// processing by the client." The first of the values is kept, and is primary
// if any of them was.
func withoutRepeats(values []MultiValue) []MultiValue {
	type combination struct{ kind, value string }
	kept := map[combination]int{}
	out := values[:0]
	for _, value := range values {
		key := combination{value.Type, value.Value}
		if at, seen := kept[key]; seen {
			out[at].Primary = out[at].Primary || value.Primary
			continue
		}
		kept[key] = len(out)
		out = append(out, value)
	}
	return out
}

// canonicalizeEmails lower-cases the domain of each address. RFC 7643
// Section 4.1.2 on emails: "Service providers SHOULD canonicalize the value
// according to [RFC5321], e.g., "bjensen@example.com" instead of
// "bjensen@EXAMPLE.COM"." RFC 5321 Section 2.4 has the local part case
// sensitive and the domain not.
func canonicalizeEmails(emails []MultiValue) {
	for i := range emails {
		if at := strings.LastIndex(emails[i].Value, "@"); at >= 0 {
			emails[i].Value = emails[i].Value[:at] + strings.ToLower(emails[i].Value[at:])
		}
	}
}

// phoneSeparators are the characters a global number is written with besides
// its digits: the visual-separator of RFC 3966 Section 3, and the space ITU-T
// E.123 prints between groups of digits.
const phoneSeparators = "-.() "

// canonicalizePhoneNumbers writes a global number as a "tel" URI. RFC 7643
// Section 4.1.2 on phoneNumbers: "Service providers SHOULD canonicalize the
// value according to [RFC3966] format, when appropriate." It is appropriate
// for a global number, which begins with "+" and is "unambiguous everywhere
// in the world" (RFC 3966 Section 5.1.4). A local number means nothing
// without a phone-context the value does not carry, so it stays as sent, and
// so does a value with parameters. The groups of digits are kept, with "-"
// where the value had spaces: '"tel" URIs MUST NOT use spaces in visual
// separators' (RFC 3966 Section 5.1.1).
func canonicalizePhoneNumbers(numbers []MultiValue) {
	for i := range numbers {
		number := strings.TrimSpace(numbers[i].Value)
		if len(number) >= 4 && strings.EqualFold(number[:4], "tel:") {
			number = strings.TrimSpace(number[4:])
		}
		if !strings.HasPrefix(number, "+") {
			continue
		}
		digits, global := 0, true
		for _, c := range number[1:] {
			switch {
			case c >= '0' && c <= '9':
				digits++
			case !strings.ContainsRune(phoneSeparators, c):
				global = false
			}
		}
		if !global || digits == 0 {
			continue
		}
		numbers[i].Value = "tel:" + strings.Join(strings.Fields(number), "-")
	}
}

// messagingServices are the values RFC 7643 Section 4.1.2 lists for the type
// of an instant messaging address, less "other".
var messagingServices = map[string]bool{"aim": true, "gtalk": true, "icq": true, "xmpp": true, "msn": true, "skype": true, "qq": true, "yahoo": true}

// canonicalizeIMs removes white space from an instant messaging address and
// lower-cases it. RFC 7643 Section 4.1.2 on ims: "No official
// canonicalization rules exist for all instant messaging addresses, but
// service providers SHOULD, when appropriate, remove all whitespace and
// convert the address to lowercase." It is appropriate for an address of a
// service the section names. An address of type "other", or of no type, is
// of a service this service provider does not know, and stays as sent.
func canonicalizeIMs(addresses []MultiValue) {
	for i := range addresses {
		if messagingServices[strings.ToLower(addresses[i].Type)] {
			addresses[i].Value = strings.ToLower(strings.Join(strings.Fields(addresses[i].Value), ""))
		}
	}
}

// isURIReference reports whether value is a URI or a relative reference, by
// the characters RFC 3986 allows in one. RFC 7643 Section 2.3.7 on the
// reference data type: "The value MUST be the absolute or relative URI of the
// target resource."
func isURIReference(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '%':
			if i+2 >= len(value) || !isHexDigit(value[i+1]) || !isHexDigit(value[i+2]) {
				return false
			}
			i += 2
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~:/?#[]@!$&'()*+,;=", c) >= 0:
		default:
			return false
		}
	}
	_, err := url.Parse(value)
	return err == nil
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// checkCertificate refuses an x509Certificates value that is not one
// certificate. RFC 7643 Section 4.1.2: "Each value contains exactly one
// DER-encoded X.509 certificate (see Section 4 of [RFC5280]), which MUST be
// base64 encoded per Section 4 of [RFC4648]. A single value MUST NOT contain
// multiple certificates". Section 2.3.6 lets a binary value leave out its
// padding: "trailing padding characters MAY be omitted". RFC 4648 Section 3.3
// has a decoder reject data with characters outside the base64 alphabet
// unless the referring specification says otherwise, and RFC 7643 does not:
// Go's decoder skips line breaks, so a value that has them is refused first.
func checkCertificate(value string) *SCIMError {
	if strings.ContainsAny(value, "\r\n") {
		return ErrInvalidValue("an x509Certificates value has line breaks, which are not characters of the base64 alphabet (RFC 4648 Section 3.3)")
	}
	der, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil {
		return ErrInvalidValue("an x509Certificates value is not base64 encoded (RFC 4648 Section 4)")
	}
	// ParseCertificate refuses input that continues after the certificate.
	if _, err := x509.ParseCertificate(der); err != nil {
		return ErrInvalidValue("an x509Certificates value is not one DER-encoded X.509 certificate: " + err.Error())
	}
	return nil
}

// countryCode returns the country of an address in upper case, and refuses a
// value that is not a country code. RFC 7643 Section 4.1.2: 'When specified,
// the value MUST be in ISO 3166-1 "alpha-2" code format'. The attribute is
// not case exact, so "the server MAY alter case for a submitted value"
// (Section 7).
func countryCode(value string) (string, *SCIMError) {
	if value == "" {
		return "", nil
	}
	code := strings.ToUpper(value)
	if len(code) != 2 || !strings.Contains(" "+countryCodes+" ", " "+code+" ") {
		return "", ErrInvalidValue(fmt.Sprintf("addresses country %q is not an ISO 3166-1 alpha-2 code", value))
	}
	return code, nil
}

// countryCodes are the 249 officially assigned ISO 3166-1 alpha-2 codes.
const countryCodes = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ " +
	"BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
	"CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ " +
	"DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
	"GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY " +
	"HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
	"KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY " +
	"MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ " +
	"NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY " +
	"QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ " +
	"TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ " +
	"VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"

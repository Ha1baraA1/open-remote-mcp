//go:build linux || windows || darwin

package hostfs

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
)

// UserAccount holds trusted OpenDirectory account facts resolved by UID on macOS.
type UserAccount struct {
	UID      int
	Username string
	HomeDir  string
	Shell    string
}

func parseDSCLAccountPlist(raw []byte) (homeDir, shell string, err error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	inRootDict := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "dict" {
			inRootDict = true
			break
		}
	}
	if !inRootDict {
		return "", "", errors.New("dscl plist contains no root dict")
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", "", err
		}
		switch el := tok.(type) {
		case xml.EndElement:
			if el.Name.Local == "dict" {
				if homeDir == "" {
					return "", "", errors.New("dscl plist missing NFSHomeDirectory")
				}
				return homeDir, shell, nil
			}
		case xml.StartElement:
			if el.Name.Local != "key" {
				if err := dec.Skip(); err != nil {
					return "", "", err
				}
				continue
			}
			var key string
			if err := dec.DecodeElement(&key, &el); err != nil {
				return "", "", err
			}
			val, err := decodePlistFirstString(dec)
			if err != nil {
				return "", "", err
			}
			switch key {
			case "dsAttrTypeStandard:NFSHomeDirectory", "NFSHomeDirectory":
				homeDir = val
			case "dsAttrTypeStandard:UserShell", "UserShell":
				shell = val
			}
		}
	}
}

func decodePlistFirstString(dec *xml.Decoder) (string, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "string":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return "", err
			}
			return s, nil
		case "array":
			var values []string
			for {
				inner, err := dec.Token()
				if err != nil {
					return "", err
				}
				switch item := inner.(type) {
				case xml.EndElement:
					if item.Name.Local == "array" {
						if len(values) == 0 {
							return "", nil
						}
						return values[0], nil
					}
				case xml.StartElement:
					if item.Name.Local == "string" {
						var s string
						if err := dec.DecodeElement(&s, &item); err != nil {
							return "", err
						}
						values = append(values, s)
					} else if err := dec.Skip(); err != nil {
						return "", err
					}
				}
			}
		default:
			if err := dec.Skip(); err != nil {
				return "", err
			}
			return "", nil
		}
	}
}

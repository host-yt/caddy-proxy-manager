package caddyapi

import (
	"fmt"
	"strconv"
	"strings"
)

// WAF directives are concatenated into the SINGLE Coraza config of a shared
// node, so a line Coraza cannot parse makes every later /load fail for every
// tenant on that node. Two gates follow from that: only a Sec* directive may
// be stored at all (no Include, which would pull a file into the rule set),
// and a scoped admin - who shares the node but answers for one tenant - may
// only suppress rules by id.

// ValidateWAFDirectives screens custom SecLang on the write path. unrestricted
// marks a platform admin with no client/reseller boundary.
func ValidateWAFDirectives(raw string, unrestricted bool) error {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := wafLineOK(line); err != nil {
			return err
		}
		if unrestricted {
			continue
		}
		if err := wafRemoveByIDOnly(line); err != nil {
			return err
		}
	}
	return nil
}

// SanitizeWAFDirectives drops stored lines that fail the structural screen and
// reports whether anything was removed. Emission-side companion of the
// validator: legacy rows must not be able to brick a node's config push.
func SanitizeWAFDirectives(raw string) (string, bool) {
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	dropped := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			kept = append(kept, trimmed)
			continue
		}
		if wafLineShape(trimmed) != nil {
			dropped = true
			continue
		}
		fields := strings.Fields(trimmed)
		if fields[0] == "SecRuleRemoveById" {
			valid := fields[:1]
			for _, id := range fields[1:] {
				if normalized, ok := NormalizeWAFRuleID(id); ok {
					valid = append(valid, normalized)
					continue
				}
				// A reversed legacy range must not discard adjacent valid IDs.
				lo, hi, isRange := strings.Cut(id, "-")
				if isRange && wafNumericID(lo) && wafNumericID(hi) {
					dropped = true
					continue
				}
				valid = append(valid, id)
			}
			fields = valid
			trimmed = strings.Join(fields, " ")
		}
		if len(fields) < 2 || wafArgsOK(fields[0], fields[1:]) != nil {
			dropped = true
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "\n"), dropped
}

func wafLineOK(line string) error {
	if err := wafLineShape(line); err != nil {
		return err
	}
	fields := strings.Fields(line)
	return wafArgsOK(fields[0], fields[1:])
}

// Check the original line before normalizing whitespace or IDs.
func wafLineShape(line string) error {
	if len(line) > 2048 {
		return fmt.Errorf("WAF directive line too long (2048 max)")
	}
	for _, r := range line {
		if r < 0x20 && r != '\t' {
			return fmt.Errorf("WAF directive contains a control character")
		}
	}
	if strings.Count(line, `"`)%2 != 0 {
		return fmt.Errorf("WAF directive has an unbalanced quote: %q", line)
	}
	name := line
	if i := strings.IndexAny(line, " \t"); i > 0 {
		name = line[:i]
	}
	if !strings.HasPrefix(name, "Sec") || len(name) < 4 {
		return fmt.Errorf("WAF directive %q is not a Sec* directive", name)
	}
	for _, r := range name[3:] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return fmt.Errorf("WAF directive %q is not a Sec* directive", name)
		}
	}
	if !knownWAFDirectives[name] {
		return fmt.Errorf("WAF directive %q is not one Coraza understands", name)
	}
	if strings.TrimSpace(line[len(name):]) == "" {
		return fmt.Errorf("WAF directive %q has no argument", name)
	}
	return nil
}

// wafArgsOK rejects arguments that cannot possibly be valid. Deliberately not a
// SecLang parser: only the shapes that are cheap and certain are screened here,
// the node-side quarantine catches the rest.
func wafArgsOK(name string, args []string) error {
	switch name {
	case "SecRuleRemoveById", "SecRuleUpdateActionById", "SecRuleUpdateTargetById":
		if name != "SecRuleRemoveById" {
			args = args[:1]
		}
		for _, id := range args {
			if _, ok := NormalizeWAFRuleID(id); !ok {
				return fmt.Errorf("%s takes numeric rule ids, got %q", name, id)
			}
		}
	case "SecRuleEngine", "SecAuditEngine":
		if !wafOneOf(args, "on", "off", "detectiononly", "relevantonly") {
			return fmt.Errorf("%s takes On, Off or DetectionOnly, got %q", name, strings.Join(args, " "))
		}
	case "SecRequestBodyAccess", "SecResponseBodyAccess", "SecContentInjection",
		"SecStreamInBodyInspection", "SecStreamOutBodyInspection", "SecUploadKeepFiles",
		"SecXmlExternalEntity", "SecRuleInheritance", "SecInterceptOnError":
		if !wafOneOf(args, "on", "off") {
			return fmt.Errorf("%s takes On or Off, got %q", name, strings.Join(args, " "))
		}
	case "SecRequestBodyLimit", "SecRequestBodyNoFilesLimit", "SecRequestBodyInMemoryLimit",
		"SecResponseBodyLimit", "SecUploadFileLimit", "SecArgumentsLimit":
		if len(args) != 1 || !wafNumericID(args[0]) {
			return fmt.Errorf("%s takes one positive number, got %q", name, strings.Join(args, " "))
		}
	}
	return nil
}

// wafOneOf reports whether args is exactly one of the accepted keywords.
func wafOneOf(args []string, accepted ...string) bool {
	if len(args) != 1 {
		return false
	}
	for _, a := range accepted {
		if strings.EqualFold(args[0], a) {
			return true
		}
	}
	return false
}

// knownWAFDirectives is the SecLang surface Coraza v3 implements. An unknown
// Sec* name is a guaranteed parse error, so it never reaches a node's /load.
// SecRemoteRules and SecRuleScript are left out on purpose: both pull code the
// panel never saw into a shared node's rule set.
var knownWAFDirectives = map[string]bool{
	"SecAction": true, "SecArgumentSeparator": true, "SecArgumentsLimit": true,
	"SecAuditEngine": true, "SecAuditLog": true, "SecAuditLogDir": true,
	"SecAuditLogDirMode": true, "SecAuditLogFileMode": true, "SecAuditLogFormat": true,
	"SecAuditLogParts": true, "SecAuditLogRelevantStatus": true, "SecAuditLogType": true,
	"SecCollectionTimeout": true, "SecComponentSignature": true, "SecConnEngine": true,
	"SecContentInjection": true, "SecDataDir": true, "SecDebugLog": true,
	"SecDebugLogLevel": true, "SecDefaultAction": true, "SecGeoLookupDB": true,
	"SecHashEngine": true, "SecHashKey": true, "SecHashMethodPm": true,
	"SecHashMethodRx": true, "SecHashParam": true, "SecHttpBlKey": true,
	"SecInterceptOnError": true, "SecMarker": true, "SecPcreMatchLimit": true,
	"SecPcreMatchLimitRecursion": true, "SecRequestBodyAccess": true,
	"SecRequestBodyInMemoryLimit": true, "SecRequestBodyLimit": true,
	"SecRequestBodyLimitAction": true, "SecRequestBodyNoFilesLimit": true,
	"SecResponseBodyAccess": true, "SecResponseBodyLimit": true,
	"SecResponseBodyLimitAction": true, "SecResponseBodyMimeType": true,
	"SecResponseBodyMimeTypesClear": true, "SecRule": true, "SecRuleEngine": true,
	"SecRuleInheritance": true, "SecRulePerfTime": true, "SecRuleRemoveById": true,
	"SecRuleRemoveByMsg": true, "SecRuleRemoveByTag": true, "SecRuleUpdateActionById": true,
	"SecRuleUpdateTargetById": true, "SecRuleUpdateTargetByMsg": true,
	"SecRuleUpdateTargetByTag": true, "SecSensorId": true, "SecServerSignature": true,
	"SecStatusEngine": true, "SecStreamInBodyInspection": true,
	"SecStreamOutBodyInspection": true, "SecTmpDir": true, "SecUnicodeMapFile": true,
	"SecUploadDir": true, "SecUploadFileLimit": true, "SecUploadFileMode": true,
	"SecUploadKeepFiles": true, "SecWebAppId": true, "SecXmlExternalEntity": true,
}

// wafRemoveByIDOnly is the structured subset a scoped admin may write.
func wafRemoveByIDOnly(line string) error {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "SecRuleRemoveById" {
		return fmt.Errorf("only SecRuleRemoveById with numeric rule ids is allowed here (got %q)", fields[0])
	}
	return wafArgsOK(fields[0], fields[1:])
}

// NormalizeWAFRuleID gives stored directives and suppressions the same decimal form.
func NormalizeWAFRuleID(id string) (string, bool) {
	lo, hi, isRange := strings.Cut(id, "-")
	l, err := strconv.Atoi(lo)
	if err != nil || l <= 0 || l > 999999999 {
		return "", false
	}
	if !isRange {
		return strconv.Itoa(l), true
	}
	h, err := strconv.Atoi(hi)
	if err != nil || h < l || h > 999999999 {
		return "", false
	}
	return strconv.Itoa(l) + "-" + strconv.Itoa(h), true
}

func wafNumericID(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n <= 999999999
}

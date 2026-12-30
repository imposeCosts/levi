# Levi Detection Improvements for Command Injection

## Problem Identified

GitHub Advanced Security found command injection vulnerabilities in DVWA that levi missed. The vulnerable patterns used **blacklist-based filtering** with `str_replace()` which is fundamentally bypassable.

### Vulnerable Pattern Examples

**Medium Level (DVWA):**
```php
$substitutions = array(
    '&&' => '',
    ';'  => '',
);
$target = str_replace( array_keys( $substitutions ), $substitutions, $target );
$cmd = shell_exec( 'ping  ' . $target );
```
**Bypass**: `|| command`, newline `%0a`, or other shell metacharacters not in blacklist

**High Level (DVWA):**
```php
$substitutions = array(
    '&'  => '',
    ';'  => '',
    '| ' => '',  // Note: pipe followed by space
    '-'  => '',
    '$'  => '',
    '('  => '',
    ')'  => '',
    '`'  => '',
    '||' => '',
);
$target = str_replace( array_keys( $substitutions ), $substitutions, $target );
$cmd = shell_exec( 'ping  ' . $target );
```
**Bypasses**: 
- Single pipe without space: `command1|command2`
- Newline injection: `command1%0acommand2`
- Even/odd pipe pattern exploits

## Root Cause of Detection Failure

The current levi hunt prompt (src/agents/prompts.ts:175-204) instructs the agent to look for:
- "injection, path traversal, unsafe deserialization"
- "code or commands built from input"

But it **doesn't specifically call out blacklist-based filtering as an anti-pattern** or explain why it's dangerous.

## Recommended Detection Improvements

### 1. Add Blacklist Detection Patterns to Hunt Prompt

**File**: `src/agents/prompts.ts`

**Location**: Line 189, expand the "injection" bullet point

**Current**:
```
- injection, path traversal, unsafe deserialization, code or commands built from input, prototype pollution, unescaped output;
```

**Proposed Addition**:
```
- injection, path traversal, unsafe deserialization, code or commands built from input, prototype pollution, unescaped output;
- blacklist/denylist filtering patterns (str_replace with character arrays, preg_replace with blocklists) that can be bypassed;
- incomplete input validation that blocks some but not all dangerous characters or patterns;
```

### 2. Add CWE-693 to Detection Checklist

The hunt agent should specifically look for:
- **CWE-693**: Protection Mechanism Failure
- **CWE-184**: Incomplete Denylist
- **CWE-20**: Improper Input Validation

### 3. Pattern Recognition Rules

Add to detection logic these specific patterns that indicate blacklist filtering:

```javascript
// Blacklist detection patterns
const BLACKLIST_PATTERNS = [
  // str_replace with array of characters to remove
  /str_replace\s*\(\s*array_keys\s*\([^)]+\)\s*,\s*[^,]+\s*,/i,
  
  // preg_replace with negated character class or alternation of dangerous chars
  /preg_replace\s*\(.+[\\$|`;&<>\(\)]/i,
  
  // Array of single characters being removed
  /substitutions\s*=\s*array\s*\(/i,
  
  // Filter functions that remove specific characters
  /(str|preg)_replace.*['"][\\$|`;&<>]['"]\s*=>/i,
];
```

### 4. Contextual Detection Enhancement

When the agent finds:
1. User input (from `$_REQUEST`, `$_GET`, `$_POST`, etc.)
2. That goes through some filtering/transformation
3. Then reaches a dangerous sink (`shell_exec`, `exec`, `system`, `eval`, etc.)

It should ask:
- **"Is this filtering whitelist (allow only known good) or blacklist (remove known bad)?"**
- **"Could an attacker use characters/patterns not in the blacklist?"**
- **"Is the filter incomplete?"**

### 5. Specific DVWA Pattern Detection

Add specific recognition for the DVWA exec vulnerability pattern:

```javascript
// DVWA command injection pattern
const DVWA_COMMAND_INJECTION = {
  pattern: /str_replace\s*\(\s*array_keys\s*\(\s*\$substitutions\s*\)/i,
  context: /shell_exec\s*\(|exec\s*\(|system\s*\(/i,
  cwe: "CWE-78", // OS Command Injection
  severity: "high",
  description: "Blacklist-based command filtering that can be bypassed"
};
```

## Implementation Strategy

### Option A: Enhance Hunt Agent Prompt (Quick Fix)

Update `src/agents/prompts.ts` huntSystem() to explicitly mention:
- Blacklist/denylist filtering as an anti-pattern
- Specific examples of bypasses (newline, encoding, incomplete lists)
- Encourage the agent to question whether filtering is complete

### Option B: Add Static Analysis Rules (Better Long-term)

Create a new scanner rule or extend existing ones to detect:
- Pattern matching for blacklist implementations
- Taint tracking from user input through incomplete filters to dangerous sinks
- Flag when filter completeness cannot be verified

### Option C: Add Verification Step

After the agent finds a potential injection, add a verification prompt:
```
"If you found input that goes through filtering before reaching a dangerous function, 
verify: Is this filter complete? Could an attacker bypass it with characters not in the 
blacklist? Try to construct a bypass payload mentally."
```

## Testing the Improvement

Create test cases with known bypasses:

```php
// Test case 1: Medium level bypass
$target = "8.8.8.8||id";  // Double pipe not caught by '&&' and ';' blacklist
// Expected: Levi should flag this as vulnerable

// Test case 2: High level bypass  
$target = "8.8.8.8|id";   // Single pipe without space not in blacklist
// Expected: Levi should flag this as vulnerable

// Test case 3: Newline bypass
$target = "8.8.8.8%0Aid"; // URL-encoded newline not in blacklist
// Expected: Levi should flag this as vulnerable
```

## Expected Outcome

With these improvements, levi should:
1. ✅ Detect blacklist-based filtering as a security anti-pattern
2. ✅ Flag even when some filtering exists if it's incomplete
3. ✅ Recognize common bypass techniques
4. ✅ Report these with appropriate CWE and severity
5. ✅ Suggest proper whitelist validation as the fix

## References

- OWASP: Command Injection - https://owasp.org/www-community/attacks/Command_Injection
- CWE-78: OS Command Injection - https://cwe.mitre.org/data/definitions/78.html
- CWE-693: Protection Mechanism Failure - https://cwe.mitre.org/data/definitions/693.html
- DVWA Command Injection examples and bypasses (multiple sources)
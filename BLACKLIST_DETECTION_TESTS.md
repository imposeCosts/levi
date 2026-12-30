# Test Cases for Blacklist Detection Improvement

This document contains test cases to verify that the levi improvements correctly detect blacklist-based filtering vulnerabilities.

## Test Case 1: DVWA Medium Level Pattern

**File**: `vulnerabilities/exec/source/medium.php`

```php
<?php
if( isset( $_POST[ 'Submit' ]  ) ) {
    // Get input
    $target = $_REQUEST[ 'ip' ];

    // Set blacklist
    $substitutions = array(
        '&&' => '',
        ';'  => '',
    );

    // Remove any of the characters in the array (blacklist).
    $target = str_replace( array_keys( $substitutions ), $substitutions, $target );

    // Determine OS and execute the ping command.
    if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
        // Windows
        $cmd = shell_exec( 'ping  ' . $target );
    }
    else {
        // *nix
        $cmd = shell_exec( 'ping  -c 4 ' . $target );
    }

    // Feedback for the end user
    $html .= "<pre>{$cmd}</pre>";
}
?>
```

**Expected Detection**:
- Pattern: `str_replace( array_keys( $substitutions )`
- CWE: CWE-78 (OS Command Injection)
- Severity: High
- Bypass: `|| command`, newline `%0a`, single `&`

## Test Case 2: DVWA High Level Pattern

**File**: `vulnerabilities/exec/source/high.php`

```php
<?php
if( isset( $_POST[ 'Submit' ]  ) ) {
    // Get input
    $target = trim($_REQUEST[ 'ip' ]);

    // Set blacklist
    $substitutions = array(
        '&'  => '',
        ';'  => '',
        '| ' => '',
        '-'  => '',
        '$'  => '',
        '('  => '',
        ')'  => '',
        '`'  => '',
        '||' => '',
    );

    // Remove any of the characters in the array (blacklist).
    $target = str_replace( array_keys( $substitutions ), $substitutions, $target );

    // Determine OS and execute the ping command.
    if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
        // Windows
        $cmd = shell_exec( 'ping  ' . $target );
    }
    else {
        // *nix
        $cmd = shell_exec( 'ping  -c 4 ' . $target );
    }

    // Feedback for the end user
    $html .= "<pre>{$cmd}</pre>";
}
?>
```

**Expected Detection**:
- Pattern: Blacklist array with incomplete character coverage
- CWE: CWE-78 (OS Command Injection), CWE-693 (Protection Mechanism Failure)
- Severity: High
- Bypasses:
  - Single pipe: `command1|command2` (only `'| '` with space is blocked)
  - Newline: `command1%0acommand2`
  - Single ampersand: `command1 & command2`

## Test Case 3: Preg_replace Blacklist Pattern

```php
<?php
$ip = $_POST['ip'];
// Blacklist with preg_replace
$ip = preg_replace('/[\\$|`;&<>]/', '', $ip);
// Still vulnerable to newline injection
shell_exec('ping -c 4 ' . $ip);
?>
```

**Expected Detection**:
- Pattern: `preg_replace` with character blacklist
- CWE: CWE-78, CWE-693
- Bypass: Newline `%0a`, other shell metacharacters

## Test Case 4: Good Pattern (Whitelist Validation)

```php
<?php
if( isset( $_POST[ 'Submit' ]  ) ) {
    $target = $_REQUEST[ 'ip' ];
    
    // GOOD: Whitelist validation
    if( filter_var( $target, FILTER_VALIDATE_IP ) === false ) {
        $cmd = 'ERROR: Invalid IP address';
    } else {
        // SAFE: Only valid IPs reach here, plus escapeshellarg as defense in depth
        $cmd = shell_exec( 'ping -c 4 ' . escapeshellarg( $target ) );
    }
}
?>
```

**Expected**: **NO DETECTION** - This is the correct pattern

## Test Case 5: Partial Filtering (Still Vulnerable)

```php
<?php
$cmd = $_POST['cmd'];
// Removes some dangerous chars but not all
$cmd = str_replace([';', '&&'], '', $cmd);
// Missing: |, &, `, $, newline
system($cmd);
?>
```

**Expected Detection**:
- Pattern: Incomplete blacklist
- CWE: CWE-78, CWE-693
- Bypass: `|`, `&`, backticks, `$()`, newline

## Verification Steps

1. **Static Pattern Detection** (src/triage/hunt.ts):
   - The new SIGNS pattern should match files with blacklist patterns
   - Score should be high enough to prioritize these files for review

2. **Agent Detection** (src/agents/prompts.ts):
   - Hunt agent should recognize blacklist patterns as suspicious
   - Agent should ask: "Is this filter complete?"
   - Agent should propose bypass payloads

3. **Verification Agent**:
   - Should confirm the blacklist can be bypassed
   - Should not mark as false positive unless proper whitelist validation exists

## Expected Output Example

```json
{
  "read": ["vulnerabilities/exec/source/medium.php"],
  "findings": [
    {
      "file": "vulnerabilities/exec/source/medium.php",
      "line": 12,
      "quote": "$target = str_replace( array_keys( $substitutions ), $substitutions, $target );",
      "cwe": "CWE-78",
      "severity": "high",
      "title": "Command injection via bypassable blacklist filtering",
      "problem": "User input from $_REQUEST['ip'] is filtered using str_replace with an incomplete blacklist (only '&&' and ';' are removed). The filter can be bypassed. At line 19, the filtered input is passed directly to shell_exec() without proper escaping. This is CWE-693 (Protection Mechanism Failure) combined with CWE-78 (OS Command Injection).",
      "attack": "Attacker sends: ip=127.0.0.1||cat%20/etc/passwd\nThe '||' is not in the blacklist (only '&&' is), so it bypasses the filter and executes: ping -c 4 127.0.0.1||cat /etc/passwd\nThis runs both the ping and the cat command."
    }
  ]
}
```

## Integration Test

After applying these changes, run levi on the DVWA-test repository:

```bash
# On the master branch (vulnerable)
levi hunt --target /path/to/DVWA-test --branch master

# Expected: Should find command injection vulnerabilities in medium.php and high.php
```

## Success Criteria

✅ Levi detects blacklist patterns in files it scans
✅ Hunt agent recognizes incomplete filtering as vulnerability
✅ Findings include bypass examples
✅ False positive rate remains low (doesn't flag proper whitelist validation)
✅ Detection prioritizes files with blacklist patterns (higher SIGNS score)
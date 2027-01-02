# Rulebook: the user's rules for every new detection

Agent 3 (dac-author) reads this file before writing a rule. Each entry is something the user
asked for along the way, for example an activity that must never alert. Code reads the entries
(`translator.rulebook`) and turns each one into tests, so an entry cannot be skipped by mistake.

## Policy

* Apply every entry whose `applies_to` matches the rule's log source. Record a decision for each
  one in `03-author/notes.json` (`rulebook`), saying whether it is relevant to this rule and why.
* An entry marked relevant gets its own detection block, `filter_rulebook_<id in lower case,
  dash as underscore>` (RB-001 is `filter_rulebook_rb_001`).
* A `high` risk entry could hide an attack if it were applied as written. Narrow it as its
  `narrowing` says, set `narrowed: true` and explain the narrowing in `how` in notes.json. That
  flags it for review in the run report and the pull request.
* Every entry is enforced as a test. The rule must not match any of the entry's
  `suppress_events`. When the rule marks the entry relevant, it must still match every
  `still_alert_events` event, which proves the narrowing did not blind it. Both lists become
  permanent project 01 unit cases (`no_match` and `match`).
* Content must be public or synthetic: no real hosts, users, detections or internal tool names.

## Entry format

Each entry is one fenced `yaml` block below (the example here is not parsed):

```text
id: RB-<3 digits>
applies_to: {product: windows | linux, category: <Sigma category>}
rule: what the user asked for, in their words
risk: low | high
narrowing: how to apply it without hiding attacks (required when risk is high)
suppress_events:        # at least 1; the rule must not match these
  - description: ...
    event: {<field>: <value>, ...}
still_alert_events:     # at least 1 when risk is high; the rule must match these when relevant
  - description: ...
    event: {<field>: <value>, ...}
```

Event fields must be fields of project 01's event schema for `applies_to`
(`dac.events.EVENT_SCHEMAS`).

## Entries

### RB-001: Microsoft.exe in a Downloads folder

From the user: "Don't trigger on Microsoft.exe executing in /Downloads/ for any future
detections." Risk is high: anyone can name a payload Microsoft.exe and put it in Downloads, so a
file-name exclusion would hide it.

```yaml
id: RB-001
applies_to:
  product: windows
  category: process_creation
rule: Do not trigger on Microsoft.exe executing in a Downloads folder.
risk: high
narrowing: >-
  Exclude only C:\Users\<user>\Downloads\Microsoft.exe (directly in a user's Downloads folder,
  any letter case) whose OriginalFileName is also Microsoft.exe, in one filter_rulebook_rb_001
  block that requires both. Never exclude by file name alone, by a path that ends in
  \Microsoft.exe, or by a Downloads subfolder.
suppress_events:
  - description: Microsoft.exe run from a user's Downloads folder, with a matching original file name.
    event:
      Image: 'C:\Users\dave\Downloads\Microsoft.exe'
      OriginalFileName: 'Microsoft.exe'
      CommandLine: '"C:\Users\dave\Downloads\Microsoft.exe" /install'
      ParentImage: 'C:\Windows\explorer.exe'
      User: 'EXAMPLE\dave'
  - description: The same file with the path in lower case.
    event:
      Image: 'c:\users\erin\downloads\microsoft.exe'
      OriginalFileName: 'Microsoft.exe'
      CommandLine: 'c:\users\erin\downloads\microsoft.exe'
      ParentImage: 'C:\Windows\explorer.exe'
      User: 'EXAMPLE\erin'
still_alert_events:
  - description: A renamed binary at that path with a different original file name.
    event:
      Image: 'C:\Users\dave\Downloads\Microsoft.exe'
      OriginalFileName: 'rclone.exe'
      CommandLine: '"C:\Users\dave\Downloads\Microsoft.exe" copy C:\Users\dave\Documents remote:backup'
      ParentImage: 'C:\Windows\System32\cmd.exe'
      User: 'EXAMPLE\dave'
  - description: Microsoft.exe run from another folder.
    event:
      Image: 'C:\Users\dave\AppData\Local\Temp\Microsoft.exe'
      OriginalFileName: 'Microsoft.exe'
      CommandLine: 'C:\Users\dave\AppData\Local\Temp\Microsoft.exe'
      ParentImage: 'C:\Windows\System32\wscript.exe'
      User: 'EXAMPLE\dave'
  - description: Microsoft.exe in a subfolder of Downloads.
    event:
      Image: 'C:\Users\dave\Downloads\tools\Microsoft.exe'
      OriginalFileName: 'Microsoft.exe'
      CommandLine: 'C:\Users\dave\Downloads\tools\Microsoft.exe'
      ParentImage: 'C:\Windows\explorer.exe'
      User: 'EXAMPLE\dave'
```

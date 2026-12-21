## RULE-SET

Source: [AdGuardSDNSFilter](https://github.com/AdguardTeam/AdGuardSDNSFilter)

The [converter](./AdGuardSDNSFilter/convert.py) generates rule sets published on the [rule-set branch](https://github.com/ounrir/surge/tree/rule-set).

| Output | Description |
| --- | --- |
| [block-important.list](https://github.com/ounrir/surge/blob/rule-set/AdGuardSDNSFilter/block-important.list) | High-priority blocking rules |
| [block.list](https://github.com/ounrir/surge/blob/rule-set/AdGuardSDNSFilter/block.list) | Standard blocking rules |
| [allow.list](https://github.com/ounrir/surge/blob/rule-set/AdGuardSDNSFilter/allow.list) | Exceptions to standard blocking rules |

**Usage**

```ini
[Rule]
RULE-SET,AdGuardSDNSFilter,REJECT,pre-matching

[Ruleset AdGuardSDNSFilter]
RULE-SET,https://raw.githubusercontent.com/ounrir/surge/refs/heads/rule-set/AdGuardSDNSFilter/block-important.list
AND,((RULE-SET,https://raw.githubusercontent.com/ounrir/surge/refs/heads/rule-set/AdGuardSDNSFilter/block.list),(NOT,((RULE-SET,https://raw.githubusercontent.com/ounrir/surge/refs/heads/rule-set/AdGuardSDNSFilter/allow.list))))
```

Priority: `block-important` > `allow` > `block`.

Updated weekly.

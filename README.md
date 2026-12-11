pip install jsonschema pyyaml
python3 validate_security_policy.py policy.yaml --schema security-policy.schema.json

#!/usr/bin/env python3
"""Validate security policy / guardrail configs (JSON or YAML) against schema and invariants."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None

DURATION_RE = re.compile(r"^([1-9][0-9]*)([hmd])$")
VALID_VLANS = {10, 20, 30, 40, 50}


def parse_duration_hours(value: str) -> float:
    """Convert duration strings (e.g. '8h', '90d', '365d') to hours; 'm' = 30 days."""
    match = DURATION_RE.fullmatch(value.strip())
    if not match:
        raise ValueError(f"invalid duration format: {value!r}")
    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "h":
        return float(amount)
    if unit == "d":
        return float(amount * 24)
    if unit == "m":
        return float(amount * 24 * 30)
    raise ValueError(f"unsupported duration unit: {unit!r}")


def load_document(path: Path) -> Any:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        if yaml is None:
            raise RuntimeError("PyYAML is required to load .yaml/.yml files (or pass JSON)")
        return yaml.safe_load(raw)
    return json.loads(raw)


def check_vlan_value(val: Any, loc: str, errors: list[str]) -> None:
    if isinstance(val, bool) or not isinstance(val, int):
        errors.append(f"{loc}: VLAN must be an integer, got {val!r}")
        return
    if not (1 <= val <= 4094):
        errors.append(f"{loc}: VLAN {val} outside 802.1Q valid range 1..4094")
    elif val not in VALID_VLANS:
        errors.append(f"{loc}: VLAN {val} not in allowed homelab set {sorted(VALID_VLANS)}")


def validate_invariants(doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    # 1. Unique rule IDs
    seen_ids: set[str] = set()
    rules = doc.get("rules", [])
    for idx, rule in enumerate(rules):
        rule_id = rule.get("id")
        if rule_id in seen_ids:
            errors.append(f"rules[{idx}].id: duplicate rule id {rule_id!r}")
        elif isinstance(rule_id, str):
            seen_ids.add(rule_id)

        # 3. VLAN invariants inside rule `when` conditions
        when = rule.get("when", {})
        if isinstance(when, dict):
            for key, val in when.items():
                if "vlan" in key.lower():
                    if isinstance(val, list):
                        for item in val:
                            check_vlan_value(item, f"rules[{idx}].when.{key}", errors)
                    else:
                        check_vlan_value(val, f"rules[{idx}].when.{key}", errors)

            # Enforce that VLAN 30 rules cannot be `allow` actions
            if when.get("source_vlan") == 30 and rule.get("action") == "allow":
                errors.append(
                    f"rules[{idx}] ({rule_id}): source_vlan 30 cannot have action 'allow'"
                )

    # 2. Duration bounds across roles and key max_age
    roles = doc.get("roles", {})
    for role_name, spec in roles.items():
        ttl_str = spec.get("max_session_ttl")
        if isinstance(ttl_str, str):
            try:
                hours = parse_duration_hours(ttl_str)
                if not (1.0 <= hours <= 168.0):
                    errors.append(
                        f"roles.{role_name}.max_session_ttl ({ttl_str}): must be between 1h and 168h"
                    )
            except ValueError as exc:
                errors.append(f"roles.{role_name}.max_session_ttl: {exc}")

    guest = roles.get("guest", {})
    max_grant_days = guest.get("max_grant_days")
    if isinstance(max_grant_days, int) and max_grant_days > 30:
        errors.append(
            f"roles.guest.max_grant_days ({max_grant_days}): exceeds 30-day guest limit"
        )

    max_age = doc.get("keys", {}).get("max_age", {})
    expected_bounds_hours: dict[str, tuple[float, float]] = {
        "master": (24.0, 8760.0),       # 1d .. 365d
        "vault": (24.0, 8760.0),        # 1d .. 365d
        "per_service": (1.0, 4320.0),   # 1h .. 180d
        "token": (1.0, 2160.0),         # 1h .. 90d
    }
    for key_name, (min_h, max_h) in expected_bounds_hours.items():
        val = max_age.get(key_name)
        if isinstance(val, str):
            try:
                hours = parse_duration_hours(val)
                if not (min_h <= hours <= max_h):
                    errors.append(
                        f"keys.max_age.{key_name} ({val}): {hours}h outside allowed [{min_h}h, {max_h}h]"
                    )
            except ValueError as exc:
                errors.append(f"keys.max_age.{key_name}: {exc}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate security policy config.")
    parser.add_argument("policy", type=Path, help="Path to policy YAML or JSON file")
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path("security-policy.schema.json"),
        help="Path to JSON Schema file (Draft 2020-12)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable validation result as JSON",
    )
    args = parser.parse_args()

    try:
        schema = json.loads(args.schema.read_text(encoding="utf-8"))
        doc = load_document(args.policy)
    except Exception as exc:
        if args.json_output:
            print(json.dumps({"valid": False, "error": str(exc)}))
        else:
            print(f"Error loading files: {exc}", file=sys.stderr)
        return 2

    validator = Draft202012Validator(schema)
    schema_errors = [
        f"{'/'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    ]

    invariant_errors = validate_invariants(doc) if not schema_errors and isinstance(doc, dict) else []
    all_errors = schema_errors + invariant_errors

    if args.json_output:
        print(
            json.dumps(
                {
                    "valid": len(all_errors) == 0,
                    "schema_errors": schema_errors,
                    "invariant_errors": invariant_errors,
                },
                indent=2,
            )
        )
    elif all_errors:
        print(f"INVALID ({len(all_errors)} issue(s)):")
        for item in all_errors:
            print(f"  - {item}")
    else:
        print(f"VALID: {args.policy}")

    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())

# TaskMaster
#### Ink-CLI Task Manager

A beautiful and feature-rich task management application that runs directly in your terminal. Built with React Ink for a smooth, interactive terminal UI experience.

![Task Master Terminal UI](assets/img_terminal.png)

## Installation

### Local Installation (Recommended)

```bash
# Install dependencies
npm install

# Build the application
npm run build

# Create a global symlink to use the 'task' command
npm link

# Now you can run the application from anywhere using:
task
```

The `npm link` command creates a symlink from your global npm bin directory to this project, allowing you to run the application with the `task` command from anywhere in your terminal.

### Development Mode

```bash
# Run in development mode (build and start)
npm run dev
```

<!-- Future option when published to npm:
### Global Installation from npm

Once published:
```bash
npm install -g taskmaster-cli
task
```
-->

## Features

✅ **Interactive Task Management**
- Create, edit, delete, and toggle task completion states
- Navigate through tasks with keyboard shortcuts
- Priority levels (low, medium, high) with color coding
- Due date management

🔄 **Task Organization**
- Sort tasks by priority, alphabetically, due date, or creation date
- Visual indicators for task status and priorities

⚙️ **Script Execution**
- Run custom scripts directly from the task manager
- View script outputs without leaving the application

🎨 **Beautiful Terminal UI**
- Modern, colorful interface with smooth interactions
- Responsive design that works in different terminal sizes
- Clear visual indicators and status messages

## Usage

### Keyboard Controls

| Key           | Function                      |
|---------------|-------------------------------|
| ↑/↓           | Navigate through tasks        |
| Space         | Toggle task completion        |
| p             | Enter priority mode           |
| 1,2,3         | Set priority directly         |
| d             | Set due date                  |
| a             | Add a new task                |
| Enter/e       | Edit the selected task        |
| s             | Access script mode            |
| o             | Sort tasks                    |
| x             | Delete task                   |
| Esc           | Exit current mode/application |

### Task Priorities

- **Low (1)**: For tasks that are not urgent
- **Medium (2)**: For tasks that have moderate importance
- **High (3)**: For critical or urgent tasks

### Modes

The application has several specialized modes:
- **List Mode**: The default view showing all tasks
- **Add Task Mode**: For creating new tasks
- **Edit Task Mode**: For modifying existing tasks
- **Priority Mode**: For changing task priorities
- **Date Mode**: For setting due dates
- **Script Mode**: For running custom scripts
- **Sort Mode**: For sorting tasks by different criteria
- **Delete Confirmation Mode**: Confirms before deleting a task

## Technologies

- [React](https://reactjs.org/): For building the user interface
- [Ink](https://github.com/vadimdemedes/ink): React for command-line apps
- [TypeScript](https://www.typescriptlang.org/): For type safety
- [Zustand](https://github.com/pmndrs/zustand): For state management

## Development

```bash
# Run in development mode (build and start)
npm run dev
```

## License

MIT

## Acknowledgements

- [Ink](https://github.com/vadimdemedes/ink) - React for CLIs
- All the open-source libraries used in this project 
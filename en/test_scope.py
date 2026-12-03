"""Quick manual test for core/scope.py - no network or subfinder needed."""
import json
import tempfile
from pathlib import Path
from core.scope import ScopeGuard, ScopeViolationError

scope_data = {
    "program_name": "test-program",
    "in_scope": ["example.com", "*.example.com"],
    "out_of_scope": ["blog.example.com"]
}

with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
    json.dump(scope_data, f)
    scope_path = f.name

guard = ScopeGuard(scope_path)

tests = [
    ("example.com", True),
    ("https://api.example.com/v1/users", True),
    ("sub.deep.example.com", True),
    ("blog.example.com", False),          # explicitly out_of_scope
    ("evil.com", False),                  # not in scope at all
    ("example.com.evil.com", False),      # classic trick - must not match
    ("notexample.com", False),
    ("BLOG.EXAMPLE.COM", False),          # case sensitivity must not bypass the filter
    ("sub.blog.example.com", False),      # a subdomain of an out_of_scope entry without *. must also be rejected (fail-safe)
]

print(f"Program: {guard.program_name}\n")
all_passed = True
for target, expected in tests:
    decision = guard.check(target)
    ok = decision.allowed == expected
    all_passed &= ok
    status = "✅" if ok else "❌"
    print(f"{status} {target:35s} -> allowed={decision.allowed} (expected: {expected}) | {decision.reason}")

print(f"\n{'All tests passed ✅' if all_passed else 'Some tests failed ❌'}")

# filter_list test
print("\n--- filter_list test ---")
mixed = ["a.example.com", "evil.com", "blog.example.com", "example.com"]
filtered = guard.filter_list(mixed)
print(f"Input: {mixed}")
print(f"Output (in-scope only): {filtered}")

# enforce test - must raise an exception
print("\n--- enforce test on an out-of-scope target ---")
try:
    guard.enforce("evil.com")
    print("❌ It should have raised an exception but did not!")
except ScopeViolationError as e:
    print(f"✅ Correctly rejected: {e}")

Path(scope_path).unlink()

# Contributing to phish-or-not

Thanks for considering a contribution. This tool aims to stay **simple, dependency-free and bilingual (EN / PT-BR)**.

## Ways to help

- Report false positives and false negatives with synthetic or redacted examples. Never include live credentials, access tokens, private URLs or personal data in a public issue.
- Suggest new brands commonly impersonated in Brazil or elsewhere
- Improve explanations so they stay clear for non-technical users
- Add tests for edge cases
- Translations / wording improvements (keep both languages in sync)

## Development

```bash
git clone https://github.com/0x52r/phish-or-not.git
cd phish-or-not
python3 tests/test_phish_or_not.py
python3 tests/test_web_api.py
```

No external dependencies. Python 3.10+.

## Pull requests

1. Keep the CLI zero-dependency.
2. Every new signal should have a clear explanation in **both** English and Portuguese.
3. Add or update a test when you change scoring logic.
4. Prefer small, focused PRs.

## Code style

- Type hints where practical
- Comments in both EN and PT when they explain non-obvious decisions
- Keep the design small: one module plus the pinned Public Suffix List
  snapshot (`public_suffix_list.dat`, MPL-2.0; refresh with
  `tools/update_public_suffix_list.py` and review the diff). No runtime
  dependencies and no runtime network fetch for reference data.

Questions? Open an issue.

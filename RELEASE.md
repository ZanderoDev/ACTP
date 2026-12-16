## ACTP 1.2.3

Install with `python -m pip install --upgrade actp==1.2.3` on Python 3.10 or later. Use `actp[hermes]==1.2.3` to merge existing Hermes YAML.

### Changes

- Added persistent bilingual CLI support (`en` and `id`) via `actp lang set id` / `actp lang set en` (or `actp lang id` / `actp lang en`), saved atomically to `~/.actp/cli_config.json` (mode `0600`, symlink-checked).
- Added per-command `--lang en|id` flag and `ACTP_LANG` environment override (precedence: `--lang` > `ACTP_LANG` > saved config > `en`).
- Default language remains `en` and all JSON command outputs, broker, and gateway execution logic remain unchanged from `1.2.2`.

### Upgrade

No state migration or gateway restart changes beyond standard package upgrade from `1.2.2`. Run `actp lang set id` or `actp lang set en` to set your preferred CLI language permanently.

[Qualification and limitations](https://github.com/ZanderoDev/ACTP/blob/main/STABILITY.md) · [Measured results](https://github.com/ZanderoDev/ACTP/blob/main/results/qualification.json)

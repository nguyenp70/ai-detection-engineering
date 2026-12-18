# LLM setup and cost

Decision: use Claude Haiku through the Anthropic API. Optionally add one local model as a comparison arm later.

## Pricing

Third-party summaries list Haiku 5.5 at about $0.10 per million input tokens and $0.50 per million output tokens for prompts up to 100k tokens, with batch at 50% off. Sources: [Finout](https://www.finout.io/blog/anthropic-api-pricing), [AIFreeAPI](https://www.aifreeapi.com/en/posts/claude-api-pricing-per-million-tokens). Confirm on Anthropic's own pricing page before relying on these numbers. The rates are also constants in `02-detection-translation-agent/src/translator/config.py`, so update them there if they change.

## Expected spend

| Work | Estimate (Haiku) |
|---|---|
| One full 50-rule translation run (project 02) | $0.10 - $0.50 |
| Ten iterations while developing | $1 - $5 |
| Review agent, one PR (project 03) | about $0.002 on Haiku, $0.04 on Sonnet |
| Review agent eval, 30 rules x 3 runs (project 03) | under $1 on Haiku |
| Triage-agent eval sweep, 100 alerts x 3 runs (project 04) | under $1 |

These are estimates based on assumed token counts. The budget guard reports real usage.

## Setup

1. Create an API key in the Anthropic console.
2. Set a monthly spend limit there ($10). This is the real backstop, because the in-code guard only estimates.
3. Copy `.env.example` to `.env` in the project folder and fill in `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL`.
4. Set `ANTHROPIC_MODEL` to the current Haiku model ID from Anthropic's models page.
5. Keep the key out of code, chat and commits. `.env` is gitignored.

## Data rules

Prompts leave the local machine. Send only public rules and synthetic events. Never send employer data.

## Local model option (later, optional)

- Size the model to the memory left after the OS and other apps. At 4-bit quantization a 7-8B model needs about 5 GB. On a 16 GB machine, 12-14B models fit only with a short context, and 30B and up do not fit.
- Tools: Ollama or LM Studio (both expose an OpenAI-compatible endpoint), or `mlx-lm`.
- Expect weaker tool calling and slower long-context speed. Treat results as a comparison arm, not the main result.

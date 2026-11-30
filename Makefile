SHELL := /bin/bash
export PATH := $(HOME)/.cargo/bin:$(PATH)
PY      := .venv/bin/python
SIDECAR := sidecar/target/release/sidecar
KEYS    := keys

.PHONY: sidecar keys keys-force up down demo eval paper test test-rust test-py lint clean eval-llm

$(SIDECAR): $(wildcard sidecar/src/*.rs) sidecar/Cargo.toml
	cd sidecar && cargo build --release

sidecar: $(SIDECAR)

## Trusted-dealer 2-of-3 FROST shares (A, G, R) + group key Y, and user-device key K_U.
keys: $(SIDECAR)
	$(SIDECAR) keygen --min 2 --max 3 --out $(KEYS)/
	$(PY) -m user_device.keygen --out $(KEYS)
	./scripts/tls.sh $(KEYS)/tls

keys-force: $(SIDECAR)
	$(SIDECAR) keygen --min 2 --max 3 --out $(KEYS)/ --force
	$(PY) -m user_device.keygen --out $(KEYS) --force
	./scripts/tls.sh $(KEYS)/tls --force

up: $(SIDECAR)
	./scripts/up.sh

down:
	./scripts/down.sh

test: test-rust test-py

test-rust:
	cd sidecar && cargo test --release

test-py: $(SIDECAR)
	$(PY) -m pytest -q

lint:
	.venv/bin/ruff check .

clean:
	cd sidecar && cargo clean

demo: up
	$(PY) -m scripts.demo

eval: $(SIDECAR)
	$(PY) -m eval.run

## E6 against live LLMs (needs DEEPSEEK_API_KEY in the environment or .env); writes
## results/llm_transcripts.jsonl, which `make eval` then re-scores without a key.
eval-llm: $(SIDECAR)
	$(PY) -m eval.llm_attacks --live --adaptive --campaigns 5 --rounds 5

## The report: copies the figures from results/ and builds paper/main.pdf (needs TeX Live
## with acmart, or upload paper/ to Overleaf).
paper:
	cp results/fig_revocation.pdf paper/figures/
	cd paper && latexmk -pdf -interaction=nonstopmode main.tex

# Convenience targets for Linux / WSL2. On native Windows use scripts\run.ps1
# or `python -m zt_graphrisk.run --config configs/scale_small.yaml`.
#
# `make` is NOT assumed to exist on Windows; the canonical, OS-agnostic entry
# point is always `python -m zt_graphrisk.run`.

CONFIG ?= configs/scale_small.yaml
PYTHON ?= python

.PHONY: all data train eval test clean help

help:
	@echo "ZT-GraphRisk make targets (CONFIG=$(CONFIG)):"
	@echo "  make all    - full pipeline: generate -> graph -> train -> score -> eval -> report"
	@echo "  make data   - generate synthetic identity logs only"
	@echo "  make train  - generate (if needed) + build graph + train the temporal GNN"
	@echo "  make eval   - run evaluation/figures/tables/report on an existing run"
	@echo "  make test   - run the unit test suite"
	@echo "  make clean  - remove generated data/runs/results artifacts"

all:
	$(PYTHON) -m zt_graphrisk.run --config $(CONFIG)

data:
	$(PYTHON) -m zt_graphrisk.run --config $(CONFIG) --stage data

train:
	$(PYTHON) -m zt_graphrisk.run --config $(CONFIG) --stage train

eval:
	$(PYTHON) -m zt_graphrisk.run --config $(CONFIG) --stage eval

test:
	$(PYTHON) -m pytest -q

clean:
	rm -rf data/synthetic runs results/tables/* results/figures/* results/REPORT.md

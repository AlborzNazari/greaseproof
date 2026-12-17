PYTHON ?= python3
export PYTHONPATH := src:$(PYTHONPATH)

.PHONY: test demo generate verify docker clean

test:
	$(PYTHON) -m pytest

demo:
	$(PYTHON) -m greaseproof demo

generate:
	$(PYTHON) -m greaseproof generate --out artifacts --seed 42

verify: generate
	$(PYTHON) -m greaseproof verify --corpus artifacts --report-dir artifacts

docker:
	docker build -t greaseproof .

clean:
	rm -rf artifacts .pytest_cache build dist src/*.egg-info .mypy_cache

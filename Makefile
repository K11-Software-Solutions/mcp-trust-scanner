.PHONY: install test demo

install:
	pip install pytest

test:
	python -m pytest tests/ -q

demo:
	python -m mcp_trust scan examples/risky --tools examples/risky/tools.json
	python -m mcp_trust scan examples/clean

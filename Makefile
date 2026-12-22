.PHONY: all build test
all: test build

build:
	@python3 generator.py
	@python3 verifier.py --report report.json

test:
	@python3 -m unittest discover -s tests

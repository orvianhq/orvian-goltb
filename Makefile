.PHONY: all build test
all: test build

build:
	@python3 generator.py
	@python3 verifier.py --report report.json

test:
	@python3 -m unittest discover -s tests

.PHONY: release-notes
release-notes:
	@python3 -m json.tool .zenodo.json > /dev/null
	@python3 -m unittest discover -s tests -p 'test_release_metadata.py'
	@printf '%s\n' 'v1.0.0 release checklist (dry run)' \
		'[ ] Confirm master and tag v1.0.0 point to a6048e9.' \
		'[ ] Check the exact release tarball SHA-256 against the supplied placeholder.' \
		'[ ] Confirm Orvian Research creator credit and Apache-2.0 / CC-BY-4.0 terms.' \
		'[ ] Review upstream license and attribution for the pinned snapshot.' \
		'[ ] Replace the pending Zenodo badge and link with the release DOI.' \
		'[ ] Review RELEASE_NOTES_v1.0.0.md and retain the COI disclosure.'

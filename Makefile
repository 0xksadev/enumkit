.PHONY: test compile clean

test:
	python3 -m unittest discover -s tests -t . -v

compile:
	python3 -m compileall -q enumkit tests

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f *.json reports/*.json 2>/dev/null || true

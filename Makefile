.PHONY: test compile lab poc clean

test:
	python3 -m unittest discover -s tests -t . -v

compile:
	python3 -m compileall -q enumkit lab tests

lab:
	python3 lab/target_server.py --port 8888

poc:
	bash scripts/poc.sh

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f *.json reports/*.json 2>/dev/null || true


.PHONY: run attack attack-correct test

PYTHON = python

run:
	$(PYTHON) -m src.demo

attack:
	$(PYTHON) attack/attack.py --target flawed

attack-correct:
	$(PYTHON) attack/attack.py --target correct

test:
	$(PYTHON) -m pytest -v

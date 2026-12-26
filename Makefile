.PHONY: help install run ssh check benchmark refresh site up down

PYTHON ?= python

help:
	@echo "make install     Python packages of the engine and the web console"
	@echo "make run         web console on http://localhost:8080"
	@echo "make ssh         SSH listener on port 2222"
	@echo "make check       quick check without Docker: probes, campaigns, speed"
	@echo "make benchmark   the full measurement against Cowrie and a real Ubuntu (needs Docker, about 4 minutes)"
	@echo "make refresh     write the measured numbers into pages and documents"
	@echo "make site        build the published site into _site/"
	@echo "make up          SSH listener and web console in containers"
	@echo "make down        stop the containers"

install:
	$(PYTHON) -m pip install -r backend/requirements.txt

run:
	$(PYTHON) -m backend.main

ssh:
	$(PYTHON) -m backend.deception_engine.ssh_honeypot_server

check:
	$(PYTHON) -m benchmarks.run --check

benchmark:
	$(PYTHON) -m pip install -r benchmarks/requirements.txt
	$(PYTHON) -m benchmarks.run

refresh:
	$(PYTHON) scripts/build_pages.py --refresh

site:
	$(PYTHON) scripts/build_pages.py

up:
	docker compose up -d --build

down:
	docker compose down

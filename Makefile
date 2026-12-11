KUSTO_IMAGE := mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest

.PHONY: kusto kusto-stop test validate coverage tf-check all

kusto:  ## Start Microsoft's Kusto emulator (Kustainer) on localhost:8080
	docker run -d --rm --name kustainer -e ACCEPT_EULA=Y -p 8080:8080 -m 4g $(KUSTO_IMAGE)
	@echo "waiting for Kusto..."; until curl -sf -X POST -H 'Content-Type: application/json' \
	  -d '{"csl":".show version"}' http://localhost:8080/v1/rest/mgmt >/dev/null; do sleep 2; done

kusto-stop:
	docker stop kustainer

validate:  ## Static rule checks + ATT&CK validation
	python scripts/validate.py

test:  ## Run rules against fixtures in Kusto, plus playbook checks
	python -m pytest

coverage:  ## Regenerate docs/COVERAGE.md and the Navigator layer
	python scripts/coverage.py

tf-check:
	terraform -chdir=terraform fmt -check -recursive
	terraform -chdir=terraform init -backend=false -input=false
	terraform -chdir=terraform validate

all: validate test coverage tf-check

.PHONY: help install test test-cov clean dev-install verify lint format demo docs

help:
	@echo "PenTest MCP - Available Commands"
	@echo "========================================"
	@echo "make install      - Install package"
	@echo "make dev-install  - Install with dev dependencies"
	@echo "make verify       - Run setup verification"
	@echo "make test         - Run test suite"
	@echo "make lint         - Run linting"
	@echo "make format       - Format code"
	@echo "make clean        - Clean build artifacts"
	@echo ""
	@echo "Quick Start:"
	@echo "  1. make dev-install"
	@echo "  2. cp .env.example .env"
	@echo "  3. make verify"

install:
	pip install -e .

dev-install:
	pip install -e ".[dev]"

verify:
	python3 -c "from pentest_mcp.mcp_server import server; print(server.name)"

test:
	pytest -v

test-cov:
	pytest --cov=pentest_mcp --cov-report=html --cov-report=term

lint:
	ruff check pentest_mcp/

format:
	ruff format pentest_mcp/

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info
	rm -rf .pytest_cache/
	rm -rf .coverage
	rm -rf htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

demo:
	@echo "See DEMO.md and FORENSICS_DEMO.md for the local MCP demo."

# Documentation
docs:
	@echo "Documentation files:"
	@echo "  README.md              - Main documentation"
	@echo "  CLAUDE_DESKTOP_CONFIG.md - Client setup"
	@echo "  DEMO.md                - Project demo guide"
	@echo "  FORENSICS_DEMO.md      - Faculty forensic case"

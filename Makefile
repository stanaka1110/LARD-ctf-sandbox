DOCKER_GID ?= $(shell getent group docker | cut -d: -f3)

.PHONY: up down logs clean build

up:
	DOCKER_GID=$(DOCKER_GID) docker compose up -d

logs:
	docker compose logs orchestrator -f

battle:
	DOCKER_GID=$(DOCKER_GID) docker compose up --build

down:
	docker compose down

clean:
	docker compose down -v

build:
	DOCKER_GID=$(DOCKER_GID) docker compose build

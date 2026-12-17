# Multi-stage image. The build stage installs the package; the runtime
# stage keeps the install and the rule files, and runs as a non-root user.
# The base image is the Google mirror of python:3.11-slim so CI does not
# depend on Docker Hub.

FROM mirror.gcr.io/library/python:3.11-slim AS build

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM mirror.gcr.io/library/python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GREASEPROOF_RULES=/opt/greaseproof/rules

COPY --from=build /install /usr/local
COPY rules /opt/greaseproof/rules

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin greaseproof \
    && chown -R greaseproof:greaseproof /opt/greaseproof

USER greaseproof
WORKDIR /home/greaseproof

ENTRYPOINT ["python", "-m", "greaseproof"]
CMD ["demo"]

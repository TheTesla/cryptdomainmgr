FROM python:3.12-slim

# openssl: used by the dhparam handler
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /cryptdomainmgr

# copy only what is needed, the working directory may contain credentials
COPY pyproject.toml README.md LICENSE entrypoint.sh ./
COPY cryptdomainmgr ./cryptdomainmgr

RUN pip install --no-cache-dir .

ENTRYPOINT ["/bin/bash", "/cryptdomainmgr/entrypoint.sh"]

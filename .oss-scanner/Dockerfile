
FROM python:3.13-trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
    && rm -rf /var/lib/apt/lists/*

# scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

RUN pip install --upgrade pip \
    && pip install tox

# Run the tests so you know the image works, but do not let a failing test abort the build.
RUN (tox -e py313-release || echo "WARNING: tests reported failures")

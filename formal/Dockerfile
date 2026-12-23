FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl ocaml-nox ocaml-findlib gcc libc6-dev make
WORKDIR /src
# the second address is the archive cache of opam; the checksum decides
RUN { curl -fsSL --retry 3 -o proverif.tar.gz https://proverif.inria.fr/proverif2.05.tar.gz \
      || curl -fsSL --retry 3 -o proverif.tar.gz https://opam.ocaml.org/cache/md5/7f/7f44869213c887f6e0febc3f890ca064; } \
    && echo "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  proverif.tar.gz" | sha256sum -c - \
    && tar xzf proverif.tar.gz --strip-components=1 \
    && ./build -nointeract \
    && install -D proverif /out/proverif

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=build /out/proverif /usr/local/bin/proverif
COPY . /formal
WORKDIR /formal
USER nobody
ENTRYPOINT ["bash", "run.sh"]

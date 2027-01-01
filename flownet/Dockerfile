FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
WORKDIR /flownet
# modes of its own, as a checkout may be closed to the user below
COPY --chmod=0644 requirements.txt .
RUN pip install --no-cache-dir --no-compile --disable-pip-version-check --root-user-action ignore --no-deps --require-hashes -r requirements.txt \
    && pip check
COPY --chmod=0644 *.py plan.json Dockerfile ./
# a sum split over threads is the same twice only when the split is
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp OMP_DYNAMIC=FALSE MKL_DYNAMIC=FALSE
USER 65532:65532
ENTRYPOINT ["python"]

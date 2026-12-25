FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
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

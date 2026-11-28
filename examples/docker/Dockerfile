FROM nginx:1.28.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-venv python3-setuptools python3-wheel \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/demo
COPY pyproject.toml .
COPY src/ src/
RUN python3 -m venv --system-site-packages /opt/venv \
    && /opt/venv/bin/python -m pip install --no-build-isolation --no-deps .
ENV PATH="/opt/venv/bin:${PATH}"

COPY examples/docker/nginx.conf /etc/nginx/nginx.conf
COPY examples/docker/demo.py .
RUN nginx -t

EXPOSE 8080
ENTRYPOINT ["/opt/venv/bin/python", "/opt/demo/demo.py"]

# image: tapis/tenants-api
# FLASKBASE_TAG=latest: a locally built flaskbase (tapipy-tapisservice: make build-flask-local)
ARG FLASKBASE_TAG=26.4.0
FROM tapis/flaskbase:${FLASKBASE_TAG}

ADD requirements.txt /home/tapis/requirements.txt
RUN pip install -r /home/tapis/requirements.txt

COPY configschema.json /home/tapis/configschema.json
COPY config-local.json /home/tapis/config.json

COPY service /home/tapis/service

RUN chown -R tapis:tapis /home/tapis
USER tapis

FROM python:3.12-slim
ARG PIP_INDEX_TOKEN=pypi-AgEIcHlwaS5vcmcCJGM2
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app app
RUN useradd --create-home app
USER app
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0"]

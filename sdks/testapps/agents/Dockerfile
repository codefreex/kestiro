# The real agent libraries for Python and Node.js, with Postgres. Built once; the proof itself runs without a network.
FROM node:22-bookworm
RUN apt-get update -q && apt-get install -yq --no-install-recommends python3-venv postgresql >/dev/null && python3 -m venv /venv
RUN /venv/bin/pip install -q openai-agents langgraph langchain langchain-openai anthropic stripe "psycopg[binary]"
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-fund --no-audit --loglevel=error @openai/agents openai @anthropic-ai/sdk ai @ai-sdk/openai-compatible @langchain/core @langchain/openai @langchain/langgraph stripe pg nodemailer zod
ENV PATH=/venv/bin:/usr/local/bin:/usr/bin:/bin KESTIRO_NO_UPDATE=1
# The first import of these libraries takes a minute on a busy computer.
RUN python3 -c "import agents, anthropic, langchain, langchain_openai, langgraph.prebuilt, stripe, psycopg"
COPY agent.py agent.mjs prove.py ./
CMD ["python3", "prove.py"]

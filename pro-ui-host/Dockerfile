FROM scratch
COPY pro-ui-host-linux /app/pro-ui-host
COPY dist /app/dist
ENV OPENSEARCH_ADDR=https://single-node-wazuh.indexer-1:9200
EXPOSE 5173
WORKDIR /app
CMD ["./pro-ui-host"]

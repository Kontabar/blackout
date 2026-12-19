# Relay de Blackout (reenvía bloques cifrados; no guarda nada en disco).
FROM node:20-alpine
WORKDIR /app
COPY relay.js ./
COPY mensajeria-demo ./mensajeria-demo
ENV HOST=0.0.0.0
ENV PORT=8790
EXPOSE 8790
CMD ["node", "relay.js"]

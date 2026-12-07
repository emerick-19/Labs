FROM node:18-alpine

# Outils présents volontairement pour refléter un vrai conteneur d'infra :
# bash pour le reverse shell de démo, curl + docker-cli pour parler à l'API
# Docker (légitimement pour l'agent, et par l'attaquant pour l'escape/bypass).
RUN apk add --no-cache bash curl docker-cli iputils

WORKDIR /app
COPY package.json .
RUN npm install --production
COPY server.js .

EXPOSE 4000
CMD ["node", "server.js"]

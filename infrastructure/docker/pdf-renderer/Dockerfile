# Air-gapped Playwright Chromium container for SSRF-proof PDF rendering
FROM mcr.microsoft.com/playwright:v1.51.0-noble

WORKDIR /app

# Create non-root spool user and spool mount point
RUN mkdir -p /var/spool/pdf-jobs/in /var/spool/pdf-jobs/out /var/spool/pdf-jobs/err \
    && chown -R pwuser:pwuser /app /var/spool/pdf-jobs

COPY package.json ./
RUN npm install --omit=dev

COPY worker.mjs ./
RUN chown -R pwuser:pwuser /app

USER pwuser

ENV NODE_ENV=production
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

CMD ["node", "worker.mjs"]

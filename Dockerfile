FROM python:3.12-slim

# Install Linux restic binary (replaces restic.exe)
RUN apt-get update && apt-get install -y --no-install-recommends \
    restic \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source files
COPY app.py init_db.py ransomware_sim.py start.sh ./
COPY templates/ ./templates/
COPY static/ ./static/

# Create runtime directories for ephemeral container runs
RUN mkdir -p app_data restic_repo restore_isolated/app_data

# Make sure start.sh is executable
RUN chmod +x start.sh

# Default port (Render overrides this with $PORT)
ENV PORT=10000
EXPOSE 10000

# Run your app (adjust if start.sh runs init_db.py + app.py)
CMD ["sh", "-c", "python init_db.py && python app.py"]

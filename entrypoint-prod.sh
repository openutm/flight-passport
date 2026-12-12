#!/bin/bash

[ -f .venv/bin/activate ] && source .venv/bin/activate

# Only wait for a host when one is given explicitly (docker compose).
# On Railway the database comes from DATABASE_URL, and migrate fails loudly if it is unreachable.
if [ -n "$POSTGRES_HOST" ]; then
    echo "Waiting for DB at $POSTGRES_HOST..."
    wait-for-it --service "$POSTGRES_HOST:${POSTGRES_PORT:-5432}" || exit 1
fi

# Apply database migrations
echo "Apply database migrations"
python manage.py migrate --noinput

echo "Setting site name"
python manage.py initialize_db

echo "Creating superuser"
python manage.py init_admin

# echo "Collecting static"
# python manage.py collectstatic --noinput

# Start server
echo "Starting server.."
gunicorn --bind "0.0.0.0:${PORT:-8000}" --workers 3 flight_passport.wsgi

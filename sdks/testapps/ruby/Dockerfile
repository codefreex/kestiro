# The same shop in Sinatra (plain Rack) and Rails.
FROM ruby:3.4
WORKDIR /app
COPY ruby /sdk
COPY testapps/ruby/Gemfile ./
RUN bundle install --quiet
COPY testapps/ruby/ ./
ENV RAILS_ENV=production RACK_ENV=production
CMD exec bundle exec puma --bind tcp://0.0.0.0:8000 --threads 4:4 --workers 2 $FRAMEWORK/config.ru

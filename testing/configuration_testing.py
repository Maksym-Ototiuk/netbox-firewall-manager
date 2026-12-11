#####################################
#                                   #
#   Config used to run unit tests   #
#                                   #
#####################################

import os

ALLOWED_HOSTS = ['*']

DATABASE = {
    'NAME': 'netbox',
    'USER': 'netbox',
    'PASSWORD': 'netbox',
    'HOST': os.environ.get('NETBOX_DB_HOST', 'localhost'),
    'PORT': os.environ.get('NETBOX_DB_PORT', ''),
    'CONN_MAX_AGE': 300,
}

REDIS_HOST = os.environ.get('NETBOX_REDIS_HOST', 'localhost')
REDIS_PORT = int(os.environ.get('NETBOX_REDIS_PORT', 6379))

REDIS = {
    'tasks': {
        'HOST': REDIS_HOST,
        'PORT': REDIS_PORT,
        'PASSWORD': '',
        'DATABASE': 0,
        'SSL': False,
    },
    'caching': {
        'HOST': REDIS_HOST,
        'PORT': REDIS_PORT,
        'PASSWORD': '',
        'DATABASE': 1,
        'SSL': False,
    },
}

SECRET_KEY = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
API_TOKEN_PEPPERS = {
    1: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
}

PLUGINS = [
    'netbox_firewall_manager',
]

PLUGINS_CONFIG = {
    'netbox_firewall_manager': {
        # A test key; never use it in production
        'encryption_key': 'test-key-0123456789abcdefghijklmnopqrstuvwxyz',
        # The tests expect empty tables; the default objects have tests of their own
        'create_default_objects': False,
    },
}

# Allows `makemigrations` (NetBox blocks it outside developer mode); set NETBOX_DEVELOPER=1
DEVELOPER = os.environ.get('NETBOX_DEVELOPER') == '1'

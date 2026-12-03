from django.apps import AppConfig


class PmeConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'pme'

    def ready(self):
        import pme.signals

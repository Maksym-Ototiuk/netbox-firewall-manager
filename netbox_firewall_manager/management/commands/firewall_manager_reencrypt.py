from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from netbox_firewall_manager import crypto
from netbox_firewall_manager.models import AccessMethod


class Command(BaseCommand):
    help = (
        'Encrypt the secrets of all access methods again with the current encryption_key. Run it after '
        'changing the key, with the old key in previous_encryption_keys; then remove the old key.'
    )

    def handle(self, *args, **options):
        if error := crypto.encryption_error():
            raise CommandError(error)

        updated = failed = 0
        with transaction.atomic():
            for method in AccessMethod.objects.select_for_update().only('pk', 'secret'):
                if crypto.is_current_key(method.secret):
                    continue
                try:
                    secret = crypto.reencrypt(method.secret)
                except crypto.DecryptionError:
                    failed += 1
                    self.stderr.write(f'Access method {method.pk}: cannot be decrypted with the configured keys')
                    continue
                # update() keeps the change out of the change log: the content is the same
                AccessMethod.objects.filter(pk=method.pk).update(secret=secret)
                updated += 1

        self.stdout.write(f'Encrypted again: {updated}. Cannot be decrypted: {failed}.')
        if failed:
            raise CommandError(
                'Some secrets cannot be decrypted. Add the key they were encrypted with to '
                'previous_encryption_keys and run the command again, or let their owners upload them again.'
            )

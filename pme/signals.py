# Ce fichier contient les automatisations importantes du système
from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver
from django.db import transaction
from decimal import Decimal

from .models import (
    Business, Role, Warehouse, CashAccount, ExpenseCategory,
    Product, StockBalance, StockMovement,
    Sale, SaleItem, Purchase, PurchaseItem,
    Expense, Payment, CashTransaction, AuditLog, Notification,
    BusinessMembership, User
)


# CRÉATION AUTOMATIQUE LORS DE LA CRÉATION D'UNE ENTREPRISE
@receiver(post_save, sender=Business)
def create_default_data_for_business(sender, instance, created, **kwargs):
    """
    Quand une nouvelle entreprise (Business) est créée, on crée automatiquement :
    - Les rôles de base
    - Un dépôt par défaut
    - Une caisse principale
    - Quelques catégories de dépenses de base
    """
    if created:
        with transaction.atomic():
            # ----- Rôles par défaut -----
            default_roles = [
                ("Propriétaire", True),
                ("Administrateur", True),
                ("Responsable", True),
                ("Caissier", True),
                ("Gestionnaire de stock", True),
                ("Comptable", True),
            ]
            for role_name, is_system in default_roles:
                Role.objects.create(
                    business=instance,
                    name=role_name,
                    is_system=is_system
                )

            # ----- Dépôt par défaut -----
            Warehouse.objects.create(
                business=instance,
                name="Dépôt principal",
                is_default=True
            )

            # ----- Caisse principale -----
            CashAccount.objects.create(
                business=instance,
                name="Caisse principale",
                type="cash",
                currency=instance.currency,
                current_balance=Decimal("0.00")
            )

            # ----- Catégories de dépenses de base -----
            default_expense_categories = [
                "Loyer",
                "Salaires",
                "Transport",
                "Électricité & Eau",
                "Fournitures",
                "Marketing",
                "Autres"
            ]
            for cat_name in default_expense_categories:
                ExpenseCategory.objects.create(
                    business=instance,
                    name=cat_name
                )


# CRÉATION AUTOMATIQUE DU STOCK LORS DE LA CRÉATION D'UN PRODUIT
@receiver(post_save, sender=Product)
def create_stock_balance_for_product(sender, instance, created, **kwargs):
    """
    Quand un nouveau produit est créé, on crée automatiquement
    un solde de stock à 0 dans le dépôt par défaut de l'entreprise.
    (Uniquement pour les produits physiques, pas les services)
    """
    if created and not instance.is_service:
        default_warehouse = Warehouse.objects.filter(
            business=instance.business,
            is_default=True
        ).first()

        if default_warehouse:
            StockBalance.objects.get_or_create(
                product=instance,
                warehouse=default_warehouse,
                defaults={'quantity': Decimal('0.000')}
            )


# GESTION AUTOMATIQUE DU STOCK LORS D'UNE VENTE CONFIRMÉE
@receiver(post_save, sender=Sale)
def handle_sale_stock_and_audit(sender, instance, created, **kwargs):
    """
    Quand une vente est confirmée :
    - On crée les mouvements de stock (sortie)
    - On met à jour les soldes de stock
    - On enregistre dans le journal d'audit
    """
    if instance.status == "confirmed":
        with transaction.atomic():
            default_warehouse = Warehouse.objects.filter(
                business=instance.business,
                is_default=True
            ).first()

            if not default_warehouse:
                return

            for item in instance.items.all():
                # Création du mouvement de stock
                StockMovement.objects.create(
                    business=instance.business,
                    product=item.product,
                    warehouse=default_warehouse,
                    type="out",
                    quantity=item.quantity,
                    unit_cost=item.unit_cost,
                    reference_type="sale",
                    reference_id=instance.id,
                    created_by=instance.created_by
                )

                # Mise à jour du solde de stock
                stock_balance, _ = StockBalance.objects.get_or_create(
                    product=item.product,
                    warehouse=default_warehouse,
                    defaults={'quantity': Decimal('0.000')}
                )
                stock_balance.quantity -= item.quantity
                stock_balance.save()

            # Journal d'audit
            AuditLog.objects.create(
                business=instance.business,
                user=instance.created_by,
                action="create_sale",
                entity_type="Sale",
                entity_id=instance.id,
                new_values={
                    "number": instance.number,
                    "total_amount": str(instance.total_amount),
                    "status": instance.status
                }
            )

# GESTION AUTOMATIQUE DU STOCK LORS DE LA RÉCEPTION D'UN ACHAT
@receiver(post_save, sender=Purchase)
def handle_purchase_reception(sender, instance, created, **kwargs):
    """
    Quand un achat passe au statut "received" ou "partially_received" :
    - On crée les mouvements de stock (entrée)
    - On met à jour les soldes de stock
    """
    if instance.status in ["received", "partially_received"]:
        with transaction.atomic():
            default_warehouse = Warehouse.objects.filter(
                business=instance.business,
                is_default=True
            ).first()

            if not default_warehouse:
                return

            for item in instance.items.all():
                if item.quantity_received > 0:
                    # Mouvement d'entrée
                    StockMovement.objects.create(
                        business=instance.business,
                        product=item.product,
                        warehouse=default_warehouse,
                        type="in",
                        quantity=item.quantity_received,
                        unit_cost=item.unit_cost,
                        reference_type="purchase",
                        reference_id=instance.id,
                        created_by=instance.created_by
                    )

                    # Mise à jour du solde
                    stock_balance, _ = StockBalance.objects.get_or_create(
                        product=item.product,
                        warehouse=default_warehouse,
                        defaults={'quantity': Decimal('0.000')}
                    )
                    stock_balance.quantity += item.quantity_received
                    stock_balance.save()

            # Journal d'audit
            AuditLog.objects.create(
                business=instance.business,
                user=instance.created_by,
                action="receive_purchase",
                entity_type="Purchase",
                entity_id=instance.id,
                new_values={
                    "number": instance.number,
                    "status": instance.status
                }
            )



# JOURNAL D'AUDIT AUTOMATIQUE POUR LES DÉPENSES
@receiver(post_save, sender=Expense)
def log_expense_creation(sender, instance, created, **kwargs):
    # Enregistre automatiquement chaque dépense dans le journal d'audit
    
    if created:
        AuditLog.objects.create(
            business=instance.business,
            user=instance.created_by,
            action="create_expense",
            entity_type="Expense",
            entity_id=instance.id,
            new_values={
                "description": instance.description,
                "amount": str(instance.amount),
                "status": instance.status
            }
        )


# CRÉATION AUTOMATIQUE D'UNE NOTIFICATION 
@receiver(post_save, sender=StockBalance)
def check_low_stock(sender, instance, **kwargs):
    # Vérifie si le stock est en dessous du seuil d'alerte et crée une notification si nécessaire
    
    product = instance.product
    if product.alert_threshold > 0 and instance.quantity <= product.alert_threshold:
        # On notifie le propriétaire de l'entreprise
        owner = product.business.owner
        Notification.objects.create(
            business=product.business,
            recipient=owner,
            type="low_stock",
            title="Stock bas",
            message=f"Le produit « {product.name} » a atteint un niveau bas ({instance.quantity} restant).",
            related_entity_type="Product",
            related_entity_id=product.id
        )

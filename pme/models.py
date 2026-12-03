from django.db import models
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin, BaseUserManager
from django.core.validators import MinValueValidator
from decimal import Decimal

# AUTHENTIFICATION ET ACCÈS
class UserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError("L'adresse e-mail est obligatoire")
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        return self.create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    # Compte utilisateur (personnel ou organisationnel)
    ACCOUNT_TYPE_CHOICES = (
        ('personal', 'Personnel'),
        ('organization', 'Organisationnel'),
    )
    STATUS_CHOICES = (
        ('active', 'Actif'),
        ('inactive', 'Inactif'),
        ('suspended', 'Suspendu'),
    )

    email = models.EmailField(unique=True)
    first_name = models.CharField(max_length=100)
    last_name = models.CharField(max_length=100)
    phone = models.CharField(max_length=20, blank=True, null=True)
    account_type = models.CharField(max_length=20, choices=ACCOUNT_TYPE_CHOICES, default='personal')
    language = models.CharField(max_length=10, default='fr')
    is_email_verified = models.BooleanField(default=False)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='active')
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = UserManager()

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['first_name', 'last_name']

    def __str__(self):
        return f"{self.first_name} {self.last_name} ({self.email})"


class Organization(models.Model):
    # Structure qui regroupe plusieurs PME
    
    name = models.CharField(max_length=255)
    email = models.EmailField()
    phone = models.CharField(max_length=20, blank=True)
    address = models.TextField(blank=True)
    country = models.CharField(max_length=100)
    legal_representative = models.ForeignKey(User, on_delete=models.PROTECT, related_name='organizations')
    status = models.CharField(max_length=20, default='active')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Organisation"
        verbose_name_plural = "Organisations"

    def __str__(self):
        return self.name


class BusinessCategory(models.Model):
    # Catégories d'entreprises (commerce, restauration, pharmacie...)
    
    name = models.CharField(max_length=100)
    is_custom = models.BooleanField(default=False)

    class Meta:
        verbose_name = "Catégorie d'entreprise"
        verbose_name_plural = "Catégories d'entreprises"

    def __str__(self):
        return self.name


class Business(models.Model):
    # Une PME (entreprise)
    STATUS_CHOICES = (
        ('active', 'Active'),
        ('inactive', 'Inactive'),
    )

    owner = models.ForeignKey(User, on_delete=models.PROTECT, related_name='owned_businesses')
    organization = models.ForeignKey(Organization, on_delete=models.SET_NULL, null=True, blank=True, related_name='businesses')
    name = models.CharField(max_length=255)
    legal_name = models.CharField(max_length=255, blank=True)
    category = models.ForeignKey(BusinessCategory, on_delete=models.PROTECT, related_name='businesses')
    country = models.CharField(max_length=100, default='Burundi')
    currency = models.CharField(max_length=3, default='BIF')
    timezone = models.CharField(max_length=50, default='Africa/Bujumbura')
    logo = models.ImageField(upload_to='business/logos/', blank=True, null=True)
    tax_number = models.CharField(max_length=50, blank=True)
    trade_register = models.CharField(max_length=50, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='active')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Entreprise"
        verbose_name_plural = "Entreprises"

    def __str__(self):
        return self.name


class Role(models.Model):
    # Rôles (propriétaire, administrateur, caissier, etc.)
    
    business = models.ForeignKey(Business, on_delete=models.CASCADE, null=True, blank=True, related_name='roles')
    name = models.CharField(max_length=50)
    is_system = models.BooleanField(default=False)

    class Meta:
        verbose_name = "Rôle"
        verbose_name_plural = "Rôles"

    def __str__(self):
        return self.name


class Permission(models.Model):
    # Permissions atomiques
    codename = models.CharField(max_length=100, unique=True)
    name = models.CharField(max_length=255)
    module = models.CharField(max_length=50)

    class Meta:
        verbose_name = "Permission"
        verbose_name_plural = "Permissions"

    def __str__(self):
        return self.name


class RolePermission(models.Model):
    
    # Association entre un rôle et une permission
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name='role_permissions')
    permission = models.ForeignKey(Permission, on_delete=models.CASCADE)

    class Meta:
        unique_together = ('role', 'permission')
        verbose_name = "Permission de rôle"
        verbose_name_plural = "Permissions de rôles"

    def __str__(self):
        return f"{self.role.name} - {self.permission.name}"


class BusinessMembership(models.Model):
    # Lien entre un utilisateur et une PME + son rôle
    
    STATUS_CHOICES = (
        ('pending', 'En attente'),
        ('active', 'Actif'),
        ('inactive', 'Inactif'),
    )

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='memberships')
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='memberships')
    role = models.ForeignKey(Role, on_delete=models.PROTECT)
    job_title = models.CharField(max_length=100, blank=True)
    department = models.CharField(max_length=100, blank=True)
    hire_date = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    invited_at = models.DateTimeField(auto_now_add=True)
    activated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ('user', 'business')
        verbose_name = "Appartenance à une entreprise"
        verbose_name_plural = "Appartenances aux entreprises"

    def __str__(self):
        return f"{self.user} - {self.business.name} ({self.role.name})"



# CATALOGUE ET STOCKS
class ProductCategory(models.Model):
    # Catégories de produits et services
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='product_categories')
    name = models.CharField(max_length=100)
    parent = models.ForeignKey('self', on_delete=models.SET_NULL, null=True, blank=True, related_name='children')

    class Meta:
        verbose_name = "Catégorie de produit"
        verbose_name_plural = "Catégories de produits"

    def __str__(self):
        return self.name


class UnitOfMeasure(models.Model):
    # Unités de mesure (pièce, kg, litre...)
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='units')
    name = models.CharField(max_length=50)
    symbol = models.CharField(max_length=10)

    class Meta:
        verbose_name = "Unité de mesure"
        verbose_name_plural = "Unités de mesure"

    def __str__(self):
        return f"{self.name} ({self.symbol})"


class Product(models.Model):
    # Produit ou service
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='products')
    sku = models.CharField(max_length=50)
    barcode = models.CharField(max_length=50, blank=True, null=True)
    name = models.CharField(max_length=255)
    category = models.ForeignKey(ProductCategory, on_delete=models.SET_NULL, null=True, blank=True, related_name='products')
    unit = models.ForeignKey(UnitOfMeasure, on_delete=models.PROTECT)
    purchase_price = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    sale_price = models.DecimalField(max_digits=18, decimal_places=2)
    alert_threshold = models.DecimalField(max_digits=18, decimal_places=3, default=Decimal('0.000'))
    is_service = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    image = models.ImageField(upload_to='products/', blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('business', 'sku')
        verbose_name = "Produit"
        verbose_name_plural = "Produits"

    def __str__(self):
        return f"{self.name} ({self.sku})"


class Warehouse(models.Model):
    # Dépôt ou magasin
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='warehouses')
    name = models.CharField(max_length=100)
    address = models.TextField(blank=True)
    is_default = models.BooleanField(default=False)

    class Meta:
        verbose_name = "Dépôt"
        verbose_name_plural = "Dépôts"

    def __str__(self):
        return self.name


class StockBalance(models.Model):
    # Quantité actuelle par produit et dépôt
    
    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name='stock_balances')
    warehouse = models.ForeignKey(Warehouse, on_delete=models.CASCADE, related_name='stock_balances')
    quantity = models.DecimalField(max_digits=18, decimal_places=3, default=Decimal('0.000'), validators=[MinValueValidator(Decimal('0.000'))])

    class Meta:
        unique_together = ('product', 'warehouse')
        verbose_name = "Solde de stock"
        verbose_name_plural = "Soldes de stock"

    def __str__(self):
        return f"{self.product.name} - {self.warehouse.name} : {self.quantity}"


class StockMovement(models.Model):
    # Tous les mouvements de stock (source de vérité)
    
    TYPE_CHOICES = (
        ('in', 'Entrée'),
        ('out', 'Sortie'),
        ('adjustment', 'Ajustement'),
        ('loss', 'Perte'),
        ('transfer', 'Transfert'),
        ('return', 'Retour'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='stock_movements')
    product = models.ForeignKey(Product, on_delete=models.PROTECT, related_name='movements')
    warehouse = models.ForeignKey(Warehouse, on_delete=models.PROTECT, related_name='movements')
    type = models.CharField(max_length=20, choices=TYPE_CHOICES)
    quantity = models.DecimalField(max_digits=18, decimal_places=3)
    unit_cost = models.DecimalField(max_digits=18, decimal_places=2, null=True, blank=True)
    reference_type = models.CharField(max_length=50, blank=True)  # sale, purchase, adjustment...
    reference_id = models.PositiveBigIntegerField(null=True, blank=True)
    created_by = models.ForeignKey(User, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Mouvement de stock"
        verbose_name_plural = "Mouvements de stock"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.type} - {self.product.name} ({self.quantity})"


# 3. CLIENTS ET FOURNISSEURS

class Partner(models.Model):
    # Client ou fournisseur (table unifiée)
    TYPE_CHOICES = (
        ('customer', 'Client'),
        ('supplier', 'Fournisseur'),
        ('both', 'Client & Fournisseur'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='partners')
    type = models.CharField(max_length=20, choices=TYPE_CHOICES)
    name = models.CharField(max_length=255)
    phone = models.CharField(max_length=20, blank=True)
    email = models.EmailField(blank=True)
    address = models.TextField(blank=True)
    tax_number = models.CharField(max_length=50, blank=True)
    notes = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Partenaire"
        verbose_name_plural = "Partenaires"

    def __str__(self):
        return f"{self.name} ({self.get_type_display()})"


#  VENTES
class Sale(models.Model):
    # En-tête de vente
    STATUS_CHOICES = (
        ('draft', 'Brouillon'),
        ('confirmed', 'Confirmée'),
        ('cancelled', 'Annulée'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='sales')
    number = models.CharField(max_length=50)
    customer = models.ForeignKey(Partner, on_delete=models.SET_NULL, null=True, blank=True, related_name='sales')
    seller = models.ForeignKey(User, on_delete=models.PROTECT, related_name='sales_as_seller')
    sale_date = models.DateTimeField()
    discount_amount = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    discount_percent = models.DecimalField(max_digits=5, decimal_places=2, default=Decimal('0.00'))
    total_amount = models.DecimalField(max_digits=18, decimal_places=2)
    paid_amount = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='confirmed')
    notes = models.TextField(blank=True)
    created_by = models.ForeignKey(User, on_delete=models.PROTECT, related_name='sales_created')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('business', 'number')
        verbose_name = "Vente"
        verbose_name_plural = "Ventes"
        ordering = ['-sale_date']

    def __str__(self):
        return f"Vente {self.number} - {self.total_amount} {self.business.currency}"


class SaleItem(models.Model):
    #Lignes de vente
    sale = models.ForeignKey(Sale, on_delete=models.CASCADE, related_name='items')
    product = models.ForeignKey(Product, on_delete=models.PROTECT)
    quantity = models.DecimalField(max_digits=18, decimal_places=3)
    unit_price = models.DecimalField(max_digits=18, decimal_places=2)
    unit_cost = models.DecimalField(max_digits=18, decimal_places=2)
    discount = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    line_total = models.DecimalField(max_digits=18, decimal_places=2)

    class Meta:
        verbose_name = "Ligne de vente"
        verbose_name_plural = "Lignes de vente"

    def __str__(self):
        return f"{self.product.name} x {self.quantity}"


class Payment(models.Model):
    # Paiement entrant ou sortant
    DIRECTION_CHOICES = (
        ('in', 'Entrant'),
        ('out', 'Sortant'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='payments')
    direction = models.CharField(max_length=10, choices=DIRECTION_CHOICES)
    amount = models.DecimalField(max_digits=18, decimal_places=2)
    currency = models.CharField(max_length=3, default='BIF')
    method = models.CharField(max_length=50)  # cash, mobile_money, bank_transfer...
    payment_date = models.DateTimeField()
    reference = models.CharField(max_length=100, blank=True)
    related_document_type = models.CharField(max_length=50)  # sale, purchase, expense
    related_document_id = models.PositiveBigIntegerField()
    cash_account = models.ForeignKey('CashAccount', on_delete=models.SET_NULL, null=True, blank=True, related_name='payments')
    created_by = models.ForeignKey(User, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Paiement"
        verbose_name_plural = "Paiements"
        ordering = ['-payment_date']

    def __str__(self):
        return f"{self.get_direction_display()} - {self.amount} ({self.method})"


# ACHATS
class Purchase(models.Model):
    # Commande ou facture fournisseur
    
    STATUS_CHOICES = (
        ('draft', 'Brouillon'),
        ('ordered', 'Commandée'),
        ('partially_received', 'Reçue partiellement'),
        ('received', 'Reçue'),
        ('paid', 'Payée'),
        ('cancelled', 'Annulée'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='purchases')
    number = models.CharField(max_length=50)
    supplier = models.ForeignKey(Partner, on_delete=models.PROTECT, related_name='purchases')
    order_date = models.DateField()
    expected_date = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=30, choices=STATUS_CHOICES, default='draft')
    total_amount = models.DecimalField(max_digits=18, decimal_places=2)
    paid_amount = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    created_by = models.ForeignKey(User, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('business', 'number')
        verbose_name = "Achat"
        verbose_name_plural = "Achats"
        ordering = ['-order_date']

    def __str__(self):
        return f"Achat {self.number} - {self.supplier.name}"


class PurchaseItem(models.Model):
    # Lignes d'achat
    purchase = models.ForeignKey(Purchase, on_delete=models.CASCADE, related_name='items')
    product = models.ForeignKey(Product, on_delete=models.PROTECT)
    quantity_ordered = models.DecimalField(max_digits=18, decimal_places=3)
    quantity_received = models.DecimalField(max_digits=18, decimal_places=3, default=Decimal('0.000'))
    unit_cost = models.DecimalField(max_digits=18, decimal_places=2)
    line_total = models.DecimalField(max_digits=18, decimal_places=2)

    class Meta:
        verbose_name = "Ligne d'achat"
        verbose_name_plural = "Lignes d'achat"

    def __str__(self):
        return f"{self.product.name} x {self.quantity_ordered}"


# DÉPENSES
class ExpenseCategory(models.Model):
    # Catégories de dépenses
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='expense_categories')
    name = models.CharField(max_length=100)

    class Meta:
        verbose_name = "Catégorie de dépense"
        verbose_name_plural = "Catégories de dépenses"

    def __str__(self):
        return self.name


class Expense(models.Model):
    # Dépense
    STATUS_CHOICES = (
        ('pending', 'En attente'),
        ('validated', 'Validée'),
        ('rejected', 'Rejetée'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='expenses')
    category = models.ForeignKey(ExpenseCategory, on_delete=models.PROTECT)
    description = models.TextField()
    amount = models.DecimalField(max_digits=18, decimal_places=2)
    expense_date = models.DateField()
    payment_method = models.CharField(max_length=50)
    cash_account = models.ForeignKey('CashAccount', on_delete=models.SET_NULL, null=True, blank=True)
    receipt_file = models.FileField(upload_to='expenses/receipts/', blank=True, null=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    validated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='expenses_validated')
    created_by = models.ForeignKey(User, on_delete=models.PROTECT, related_name='expenses_created')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Dépense"
        verbose_name_plural = "Dépenses"
        ordering = ['-expense_date']

    def __str__(self):
        return f"{self.description[:50]} - {self.amount}"

# GESTION FINANCIÈRE
class CashAccount(models.Model):
    # Caisse, banque ou mobile money
    TYPE_CHOICES = (
        ('cash', 'Caisse'),
        ('bank', 'Banque'),
        ('mobile_money', 'Mobile Money'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='cash_accounts')
    name = models.CharField(max_length=100)
    type = models.CharField(max_length=20, choices=TYPE_CHOICES)
    currency = models.CharField(max_length=3, default='BIF')
    current_balance = models.DecimalField(max_digits=18, decimal_places=2, default=Decimal('0.00'))
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = "Compte de caisse"
        verbose_name_plural = "Comptes de caisse"

    def __str__(self):
        return f"{self.name} ({self.get_type_display()})"


class CashTransaction(models.Model):
    # Mouvement de trésorerie
    DIRECTION_CHOICES = (
        ('in', 'Entrée'),
        ('out', 'Sortie'),
    )

    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='cash_transactions')
    cash_account = models.ForeignKey(CashAccount, on_delete=models.PROTECT, related_name='transactions')
    direction = models.CharField(max_length=10, choices=DIRECTION_CHOICES)
    amount = models.DecimalField(max_digits=18, decimal_places=2)
    description = models.CharField(max_length=255, blank=True)
    related_document_type = models.CharField(max_length=50, blank=True)
    related_document_id = models.PositiveBigIntegerField(null=True, blank=True)
    created_by = models.ForeignKey(User, on_delete=models.PROTECT)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Mouvement de caisse"
        verbose_name_plural = "Mouvements de caisse"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.get_direction_display()} - {self.amount} ({self.cash_account.name})"


# FACTURATION
class Invoice(models.Model):
    # Facture ou reçu généré
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='invoices')
    number = models.CharField(max_length=50)
    source_type = models.CharField(max_length=20)  # sale, purchase
    source_id = models.PositiveBigIntegerField()
    issue_date = models.DateField()
    due_date = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=20, default='issued')
    pdf_file = models.FileField(upload_to='invoices/', blank=True, null=True)
    total_amount = models.DecimalField(max_digits=18, decimal_places=2)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('business', 'number')
        verbose_name = "Facture"
        verbose_name_plural = "Factures"

    def __str__(self):
        return f"Facture {self.number}"


# TRAÇABILITÉ ET NOTIFICATIONS
class AuditLog(models.Model):
    # Journal d'audit (ajout seul - immutable)
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='audit_logs')
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=50)
    entity_type = models.CharField(max_length=50)
    entity_id = models.PositiveBigIntegerField()
    old_values = models.JSONField(null=True, blank=True)
    new_values = models.JSONField(null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Journal d'audit"
        verbose_name_plural = "Journaux d'audit"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.action} - {self.entity_type} #{self.entity_id}"


class Notification(models.Model):
    # Notifications dans l'application
    business = models.ForeignKey(Business, on_delete=models.CASCADE, related_name='notifications')
    recipient = models.ForeignKey(User, on_delete=models.CASCADE, related_name='notifications')
    type = models.CharField(max_length=50)
    title = models.CharField(max_length=255)
    message = models.TextField()
    is_read = models.BooleanField(default=False)
    related_entity_type = models.CharField(max_length=50, blank=True)
    related_entity_id = models.PositiveBigIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Notification"
        verbose_name_plural = "Notifications"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.title} - {self.recipient}"
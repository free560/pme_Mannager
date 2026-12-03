
from django.contrib import admin

from .models import *

# 1. AUTHENTIFICATION ET GESTION DES ACCÈS
admin.site.register(User)
admin.site.register(Organization)
admin.site.register(BusinessCategory)
admin.site.register(Business)
admin.site.register(Role)
admin.site.register(Permission)
admin.site.register(RolePermission)
admin.site.register(BusinessMembership)

# CATALOGUE ET GESTION DES STOCKS
admin.site.register(ProductCategory)
admin.site.register(UnitOfMeasure)
admin.site.register(Product)
admin.site.register(Warehouse)
admin.site.register(StockBalance)
admin.site.register(StockMovement)

# CLIENTS ET FOURNISSEURS
admin.site.register(Partner)

# GESTION DES VENTES
admin.site.register(Sale)
admin.site.register(SaleItem)
admin.site.register(Payment)

# 5. GESTION DES ACHATS
admin.site.register(Purchase)
admin.site.register(PurchaseItem)

# GESTION DES DÉPENSES
admin.site.register(ExpenseCategory)
admin.site.register(Expense)

#  GESTION FINANCIÈRE
admin.site.register(CashAccount)
admin.site.register(CashTransaction)

# FACTURATION
admin.site.register(Invoice)

# TRAÇABILITÉ ET NOTIFICATIONS
admin.site.register(AuditLog)
admin.site.register(Notification)

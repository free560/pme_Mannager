from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenRefreshView

from .views import *

router = DefaultRouter()

# Auth & structure
router.register("users", UserViewSet, basename="users")
router.register("organizations", OrganizationViewSet, basename="organizations")
router.register("business-categories", BusinessCategoryViewSet, basename="business-categories")
router.register("businesses", BusinessViewSet, basename="businesses")
router.register("roles", RoleViewSet, basename="roles")
router.register("permissions", PermissionViewSet, basename="permissions")
router.register("role-permissions", RolePermissionViewSet, basename="role-permissions")
router.register("memberships", BusinessMembershipViewSet, basename="memberships")

# Catalogue & stocks
router.register("product-categories", ProductCategoryViewSet, basename="product-categories")
router.register("units", UnitOfMeasureViewSet, basename="units")
router.register("products", ProductViewSet, basename="products")
router.register("warehouses", WarehouseViewSet, basename="warehouses")
router.register("stock-balances", StockBalanceViewSet, basename="stock-balances")
router.register("stock-movements", StockMovementViewSet, basename="stock-movements")

# Partenaires
router.register("partners", PartnerViewSet, basename="partners")

# Ventes & paiements
router.register("sales", SaleViewSet, basename="sales")
router.register("payments", PaymentViewSet, basename="payments")

# Achats
router.register("purchases", PurchaseViewSet, basename="purchases")

# Dépenses
router.register("expense-categories", ExpenseCategoryViewSet, basename="expense-categories")
router.register("expenses", ExpenseViewSet, basename="expenses")

# Caisse
router.register("cash-accounts", CashAccountViewSet, basename="cash-accounts")

# Audit & notifications
router.register("audit-logs", AuditLogViewSet, basename="audit-logs")
router.register("notifications", NotificationViewSet, basename="notifications")

urlpatterns = [
    path("", include(router.urls)),

    # AUTH JWT
    path("auth/login/", CustomTokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("auth/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    path("auth/register/", RegisterView.as_view(), name="register"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("auth/change-password/", ChangePasswordView.as_view(), name="change_password"),
]


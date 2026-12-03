from rest_framework import serializers
from drf_spectacular.utils import extend_schema_field
from django.db import IntegrityError, transaction
from decimal import Decimal
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from django.conf import settings

from .models import *


# OUTILS DE VALIDATION
def get_request_user(serializer):
    # Retourne l'utilisateur authentifié transmis dans le contexte du serializer.
    request = serializer.context.get("request")

    if request and request.user and request.user.is_authenticated:
        return request.user

    return None


def get_context_business(serializer):
    # Retourne l'entreprise sélectionnée par la view.
    return serializer.context.get("business")


class APIResponseSerializer(serializers.Serializer):
    success = serializers.BooleanField()
    message = serializers.CharField()
    data = serializers.JSONField(allow_null=True)


# JWT AUTHENTICATION
class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    """
    Personnalise le contenu du token JWT.
    Ajoute des infos utiles côté frontend.
    """
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)

        token["email"] = user.email
        token["first_name"] = user.first_name
        token["last_name"] = user.last_name
        token["account_type"] = user.account_type
        token["is_email_verified"] = user.is_email_verified
        token["language"] = user.language

        return token

    def validate(self, attrs):
        data = super().validate(attrs)

        # Bloquer les comptes non vérifiés ou non actifs
        if not settings.DEBUG:          # actif seulement quand DEBUG=False
            if not self.user.is_email_verified:
                raise serializers.ValidationError(
                    "Veuillez vérifier votre adresse e-mail avant de vous connecter."
                )

        if self.user.status != "active":
            raise serializers.ValidationError(
                "Votre compte est désactivé ou suspendu."
            )

        # Infos utilisateur dans la réponse JSON
        data["user"] = {
            "id": self.user.id,
            "email": self.user.email,
            "first_name": self.user.first_name,
            "last_name": self.user.last_name,
            "account_type": self.user.account_type,
            "is_email_verified": self.user.is_email_verified,
            "language": self.user.language,
            "status": self.user.status,
        }
        return data


# ============================================================
# UTILISATEURS
# ============================================================

class UserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(
        write_only=True,
        required=False,
        min_length=8,
        style={"input_type": "password"},
    )

    class Meta:
        model = User
        fields = '__all__'
        read_only_fields = [
            "id", "is_email_verified", "status", "is_active", "is_staff",
            "is_superuser", "created_at", "updated_at",
        ]

    def validate_email(self, value):
        email = User.objects.normalize_email(value).lower()
        queryset = User.objects.filter(email__iexact=email)

        if self.instance:
            queryset = queryset.exclude(pk=self.instance.pk)

        if queryset.exists():
            raise serializers.ValidationError("Cette adresse e-mail est déjà utilisée.")

        return email

    def create(self, validated_data):
        password = validated_data.pop("password", None)

        if not password:
            raise serializers.ValidationError({"password": "Le mot de passe est obligatoire."})

        return User.objects.create_user(password=password, **validated_data)

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)

        for attribute, value in validated_data.items():
            setattr(instance, attribute, value)

        if password:
            instance.set_password(password)
        instance.save()

        return instance


# ============================================================
# ORGANISATIONS
# ============================================================
class OrganizationSerializer(serializers.ModelSerializer):
    legal_representative_name = serializers.SerializerMethodField()
    legal_representative_email = serializers.EmailField(
        source="legal_representative.email", read_only=True
    )
    @extend_schema_field(serializers.CharField)
    def get_legal_representative_name(self, obj) ->str:
        return (
            f"{obj.legal_representative.first_name} "
            f"{obj.legal_representative.last_name}"
        ).strip() or ""

    class Meta:
        model = Organization
        fields = '__all__'
        read_only_fields = [
            "id", "legal_representative", "status", "created_at",
        ]

    def create(self, validated_data):
        user = get_request_user(self)
        if not user:
            raise serializers.ValidationError(
                "Un utilisateur authentifié est nécessaire."
            )
        return Organization.objects.create(legal_representative=user, **validated_data)


# ============================================================
# CATÉGORIES D'ENTREPRISES
# ============================================================

class BusinessCategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = BusinessCategory
        fields = '__all__'
        read_only_fields = ["id", "is_custom"]


# ============================================================
# ENTREPRISES
# ============================================================

class BusinessSerializer(serializers.ModelSerializer):
    owner_name = serializers.SerializerMethodField()
    owner_email = serializers.EmailField(source="owner.email", read_only=True)
    category_name = serializers.CharField(source="category.name", read_only=True)
    organization_name = serializers.CharField(
        source="organization.name", read_only=True, allow_null=True
    )
   
    @extend_schema_field(serializers.CharField())
    def get_owner_name(self, obj) -> str:
        return f"{obj.owner.first_name} {obj.owner.last_name}".strip() or ""

    class Meta:
        model = Business
        fields = '__all__'
        read_only_fields = ["id", "owner", "status", "created_at"]

    def validate_organization(self, organization):
        if organization is None:
            return organization

        user = get_request_user(self)
        if not user:
            raise serializers.ValidationError("Un utilisateur authentifié est nécessaire.")

        if organization.legal_representative_id != user.id:
            raise serializers.ValidationError(
                "Vous ne pouvez pas associer cette organisation à votre entreprise."
            )
        return organization

    def create(self, validated_data):
        user = get_request_user(self)
        if not user:
            raise serializers.ValidationError("Un utilisateur authentifié est nécessaire.")
        return Business.objects.create(owner=user, **validated_data)


# ============================================================
# RÔLES
# ============================================================

class RoleSerializer(serializers.ModelSerializer):
    business_name = serializers.CharField(
        source="business.name", read_only=True, allow_null=True
    )

    class Meta:
        model = Role
        fields = '__all__'
        read_only_fields = ["business", "is_system"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError(
                "L'entreprise doit être définie par le backend."
            )
        return Role.objects.create(business=business, **validated_data)

    def validate_name(self, value):
        business = get_context_business(self)
        if business:
            queryset = Role.objects.filter(business=business, name__iexact=value)
            if self.instance:
                queryset = queryset.exclude(pk=self.instance.pk)
            if queryset.exists():
                raise serializers.ValidationError(
                    "Ce rôle existe déjà dans cette entreprise."
                )
        return value.strip()


# ============================================================
# PERMISSIONS
# ============================================================

class PermissionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Permission
        fields = '__all__'
        read_only_fields = ["id"]

    def validate_codename(self, value):
        queryset = Permission.objects.filter(codename__iexact=value)
        if self.instance:
            queryset = queryset.exclude(pk=self.instance.pk)
        if queryset.exists():
            raise serializers.ValidationError("Ce code de permission existe déjà.")
        return value


# ============================================================
# ASSOCIATION RÔLE / PERMISSION
# ============================================================

class RolePermissionSerializer(serializers.ModelSerializer):
    role_name = serializers.CharField(source="role.name", read_only=True)
    permission_codename = serializers.CharField(source="permission.codename", read_only=True)
    permission_name = serializers.CharField(source="permission.name", read_only=True)

    class Meta:
        model = RolePermission
        fields = '__all__'
        read_only_fields = ["id"]

    def validate(self, attrs):
        role = attrs.get("role", self.instance.role if self.instance else None)
        business = get_context_business(self)

        if role is None:
            raise serializers.ValidationError({"role": "Un rôle est obligatoire."})

        if not business:
            raise serializers.ValidationError(
                {"business": "Une entreprise doit être sélectionnée."}
            )

        if role.business_id != business.id:
            raise serializers.ValidationError(
                {"role": "Ce rôle n'appartient pas à l'entreprise sélectionnée."}
            )
        return attrs

    def create(self, validated_data):
        try:
            with transaction.atomic():
                return RolePermission.objects.create(**validated_data)
        except IntegrityError:
            raise serializers.ValidationError(
                "Cette permission est déjà attribuée à ce rôle."
            )


# ============================================================
# ADHÉSIONS DES UTILISATEURS AUX ENTREPRISES
# ============================================================
class BusinessMembershipSerializer(serializers.ModelSerializer):
    user_email = serializers.EmailField(source="user.email", read_only=True)
    user_full_name = serializers.SerializerMethodField()
    business_name = serializers.CharField(source="business.name", read_only=True)
    role_name = serializers.CharField(source="role.name", read_only=True)

    class Meta:
        model = BusinessMembership
        fields = '__all__'
        read_only_fields = ["id", "business", "status", "invited_at", "activated_at"]

    @extend_schema_field(serializers.CharField())
    def get_user_full_name(self, obj) -> str:
        return f"{obj.user.first_name} {obj.user.last_name}".strip() or ""

    def validate(self, attrs):
        business = get_context_business(self)
        user = attrs.get("user", self.instance.user if self.instance else None)
        role = attrs.get("role", self.instance.role if self.instance else None)

        errors = {}
        if not business:
            errors["business"] = "L'entreprise doit être définie par le backend."
        if not user:
            errors["user"] = "Un utilisateur est obligatoire."
        if not role:
            errors["role"] = "Un rôle est obligatoire."

        if errors:
            raise serializers.ValidationError(errors)

        if not user.is_active or user.status != "active":
            raise serializers.ValidationError(
                {"user": "Cet utilisateur ne possède pas un compte actif."}
            )

        if role.business_id != business.id:
            raise serializers.ValidationError(
                {"role": "Le rôle sélectionné n'appartient pas à cette entreprise."}
            )

        queryset = BusinessMembership.objects.filter(user=user, business=business)
        if self.instance:
            queryset = queryset.exclude(pk=self.instance.pk)

        if queryset.exists():
            raise serializers.ValidationError(
                {"user": "Cet utilisateur possède déjà une adhésion dans cette entreprise."}
            )
        return attrs

    def create(self, validated_data):
        business = get_context_business(self)
        try:
            with transaction.atomic():
                return BusinessMembership.objects.create(business=business, **validated_data)
        except IntegrityError:
            raise serializers.ValidationError(
                "Impossible de créer cette adhésion. "
                "Vérifiez que l'utilisateur n'est pas déjà membre."
            )


# ============================================================
# CATALOGUE ET STOCKS
# ============================================================

class ProductCategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = ProductCategory
        fields = '__all__'
        read_only_fields = ["id", "business"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return ProductCategory.objects.create(business=business, **validated_data)


class UnitOfMeasureSerializer(serializers.ModelSerializer):
    class Meta:
        model = UnitOfMeasure
        fields = '__all__'
        read_only_fields = ["id", "business"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return UnitOfMeasure.objects.create(business=business, **validated_data)


class ProductSerializer(serializers.ModelSerializer):
    category_name = serializers.CharField(source="category.name", read_only=True, allow_null=True)
    unit_name = serializers.CharField(source="unit.name", read_only=True)
    unit_symbol = serializers.CharField(source="unit.symbol", read_only=True)

    class Meta:
        model = Product
        fields = '__all__'
        read_only_fields = ["id", "business", "created_at"]

    def validate_sku(self, value):
        business = get_context_business(self)
        if business:
            qs = Product.objects.filter(business=business, sku__iexact=value)
            if self.instance:
                qs = qs.exclude(pk=self.instance.pk)
            if qs.exists():
                raise serializers.ValidationError("Ce SKU existe déjà dans cette entreprise.")
        return value.strip()

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return Product.objects.create(business=business, **validated_data)


class WarehouseSerializer(serializers.ModelSerializer):
    class Meta:
        model = Warehouse
        fields = ["id", "business", "name", "address", "is_default"]
        read_only_fields = ["id", "business"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return Warehouse.objects.create(business=business, **validated_data)


class StockBalanceSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", read_only=True)
    product_sku = serializers.CharField(source="product.sku", read_only=True)
    warehouse_name = serializers.CharField(source="warehouse.name", read_only=True)

    class Meta:
        model = StockBalance
        fields = '__all__'
        read_only_fields = ["id"]


class StockMovementSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", read_only=True)
    warehouse_name = serializers.CharField(source="warehouse.name", read_only=True)
    created_by_name = serializers.SerializerMethodField()
    
    @extend_schema_field(serializers.CharField())
    def get_created_by_name(self, obj) -> str:
        return f"{obj.created_by.first_name} {obj.created_by.last_name}".strip() or ""

    class Meta:
        model = StockMovement
        fields = '__all__'
        read_only_fields = ["id", "business", "created_by", "created_at"]


# ============================================================
# PARTENAIRES (CLIENTS / FOURNISSEURS)
# ============================================================

class PartnerSerializer(serializers.ModelSerializer):
    class Meta:
        model = Partner
        fields = '__all__'
        read_only_fields = ["id", "business", "created_at"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return Partner.objects.create(business=business, **validated_data)


# ============================================================
# VENTES
# ============================================================

class SaleItemSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", read_only=True)

    class Meta:
        model = SaleItem
        fields = '__all__'
        read_only_fields = ["id", "line_total"]


class SaleSerializer(serializers.ModelSerializer):
    items = SaleItemSerializer(many=True)
    customer_name = serializers.CharField(source="customer.name", read_only=True, allow_null=True)
    seller_name = serializers.SerializerMethodField()
    remaining_amount = serializers.SerializerMethodField()

    @extend_schema_field(serializers.CharField())
    def get_seller_name(self, obj) -> str:
        return f"{obj.seller.first_name} {obj.seller.last_name}".strip() or ""

    @extend_schema_field(serializers.DecimalField(max_digits=12, decimal_places=2))
    def get_remaining_amount(self, obj) -> Decimal:
        return obj.total_amount - obj.paid_amount

    class Meta:
        model = Sale
        fields = '__all__'
        read_only_fields = [
            "id", "business", "number", "seller", "total_amount",
            "paid_amount", "status", "created_by", "created_at",
        ]

    def create(self, validated_data):
        items_data = validated_data.pop("items")
        business = get_context_business(self)
        user = get_request_user(self)

        if not business or not user:
            raise serializers.ValidationError("Entreprise et utilisateur requis.")

        with transaction.atomic():
            last_sale = Sale.objects.filter(business=business).order_by("-id").first()
            next_num = 1 if not last_sale else int(last_sale.number.split("-")[-1]) + 1
            number = f"VTE-{business.id:04d}-{next_num:06d}"

            total = Decimal("0.00")
            for item in items_data:
                line = (item["quantity"] * item["unit_price"]) - item.get("discount", Decimal("0.00"))
                total += line

            discount_amount = validated_data.get("discount_amount", Decimal("0.00"))
            discount_percent = validated_data.get("discount_percent", Decimal("0.00"))
            if discount_percent > 0:
                discount_amount = total * (discount_percent / Decimal("100"))
            total -= discount_amount

            sale = Sale.objects.create(
                business=business,
                number=number,
                seller=user,
                created_by=user,
                total_amount=total,
                paid_amount=Decimal("0.00"),
                status="confirmed",
                **validated_data,
            )

            for item_data in items_data:
                product = item_data["product"]
                qty = item_data["quantity"]
                unit_price = item_data["unit_price"]
                unit_cost = item_data.get("unit_cost", product.purchase_price)
                discount = item_data.get("discount", Decimal("0.00"))
                line_total = (qty * unit_price) - discount

                SaleItem.objects.create(
                    sale=sale,
                    product=product,
                    quantity=qty,
                    unit_price=unit_price,
                    unit_cost=unit_cost,
                    discount=discount,
                    line_total=line_total,
                )

            return sale


# ============================================================
# PAIEMENTS
# ============================================================

class PaymentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Payment
        fields = '__all__'
        read_only_fields = ["id", "business", "created_by", "created_at"]

    def create(self, validated_data):
        business = get_context_business(self)
        user = get_request_user(self)
        if not business or not user:
            raise serializers.ValidationError("Entreprise et utilisateur requis.")
        return Payment.objects.create(
            business=business, created_by=user, **validated_data
        )


# ACHATS
class PurchaseItemSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", read_only=True)

    class Meta:
        model = PurchaseItem
        fields = '__all__'
        read_only_fields = ["id", "line_total"]


class PurchaseSerializer(serializers.ModelSerializer):
    items = PurchaseItemSerializer(many=True)
    supplier_name = serializers.CharField(source="supplier.name", read_only=True)
    remaining_amount = serializers.SerializerMethodField()


    @extend_schema_field(serializers.DecimalField(max_digits=12,decimal_places=2))
    def get_remaining_amount(self, obj) -> Decimal:
        return obj.total_amount - obj.paid_amount

    class Meta:
        model = Purchase
        fields = '__all__'
        read_only_fields = [
            "id", "business", "number", "status", "total_amount",
            "paid_amount", "created_by", "created_at",
        ]

    def create(self, validated_data):
        items_data = validated_data.pop("items")
        business = get_context_business(self)
        user = get_request_user(self)

        if not business or not user:
            raise serializers.ValidationError("Entreprise et utilisateur requis.")

        with transaction.atomic():
            last = Purchase.objects.filter(business=business).order_by("-id").first()
            next_num = 1 if not last else int(last.number.split("-")[-1]) + 1
            number = f"ACH-{business.id:04d}-{next_num:06d}"

            total = Decimal("0.00")
            for item in items_data:
                line = item["quantity_ordered"] * item["unit_cost"]
                total += line

            purchase = Purchase.objects.create(
                business=business,
                number=number,
                created_by=user,
                total_amount=total,
                paid_amount=Decimal("0.00"),
                status="ordered",
                **validated_data,
            )

            for item_data in items_data:
                qty = item_data["quantity_ordered"]
                unit_cost = item_data["unit_cost"]
                PurchaseItem.objects.create(
                    purchase=purchase,
                    product=item_data["product"],
                    quantity_ordered=qty,
                    quantity_received=Decimal("0.000"),
                    unit_cost=unit_cost,
                    line_total=qty * unit_cost,
                )

            return purchase


# ============================================================
# DÉPENSES
# ============================================================

class ExpenseCategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = ExpenseCategory
        fields = ["id", "business", "name"]
        read_only_fields = ["id", "business"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return ExpenseCategory.objects.create(business=business, **validated_data)


class ExpenseSerializer(serializers.ModelSerializer):
    category_name = serializers.CharField(source="category.name", read_only=True)
    created_by_name = serializers.SerializerMethodField()

    @extend_schema_field(serializers.CharField())
    def get_created_by_name(self, obj) -> str:
        return f"{obj.created_by.first_name} {obj.created_by.last_name}".strip() or ""

    class Meta:
        model = Expense
        fields = '__all__'
        read_only_fields = [
            "id", "business", "status", "validated_by", "created_by", "created_at",
        ]

    def create(self, validated_data):
        business = get_context_business(self)
        user = get_request_user(self)
        if not business or not user:
            raise serializers.ValidationError("Entreprise et utilisateur requis.")
        return Expense.objects.create(
            business=business, created_by=user, status="pending", **validated_data
        )


# ============================================================
# CAISSE / TRÉSORERIE
# ============================================================

class CashAccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = CashAccount
        fields = '__all__'
        read_only_fields = ["id", "business", "current_balance"]

    def create(self, validated_data):
        business = get_context_business(self)
        if not business:
            raise serializers.ValidationError("L'entreprise doit être définie par le backend.")
        return CashAccount.objects.create(business=business, **validated_data)


class CashTransactionSerializer(serializers.ModelSerializer):
    cash_account_name = serializers.CharField(source="cash_account.name", read_only=True)

    class Meta:
        model = CashTransaction
        fields = '__all__'
        read_only_fields = ["id", "business", "created_by", "created_at"]


# ============================================================
# FACTURES
# ============================================================

class InvoiceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Invoice
        fields = '__all__'
        read_only_fields = ["id", "business", "created_at"]


# ============================================================
# AUDIT & NOTIFICATIONS
# ============================================================
class AuditLogSerializer(serializers.ModelSerializer):
    user_name = serializers.SerializerMethodField()

    @extend_schema_field(serializers.CharField())
    def get_user_name(self, obj) -> str:
        if obj.user:
            return f"{obj.user.first_name} {obj.user.last_name}".strip() or ""
        return None

    class Meta:
        model = AuditLog
        fields = [
            "id", "business", "user", "user_name", "action",
            "entity_type", "entity_id", "old_values", "new_values",
            "ip_address", "user_agent", "created_at",
        ]
        read_only_fields = fields


class NotificationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Notification
        fields = [
            "id", "business", "recipient", "type", "title", "message",
            "is_read", "related_entity_type", "related_entity_id", "created_at",
        ]
        read_only_fields = [
            "id", "business", "recipient", "type", "title", "message",
            "related_entity_type", "related_entity_id", "created_at",
        ]


class LogoutRequestSerializer(serializers.Serializer):
    refresh = serializers.CharField(required=True, help_text="Refresh token à révoquer.")


class ChangePasswordRequestSerializer(serializers.Serializer):
    old_password = serializers.CharField(required=True, write_only=True)
    new_password = serializers.CharField(required=True, min_length=8, write_only=True)

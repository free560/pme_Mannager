from django.db import transaction
from django.utils import timezone
from django.shortcuts import get_object_or_404
from decimal import Decimal

from drf_spectacular.utils import extend_schema, OpenApiResponse, OpenApiParameter
from rest_framework import status, viewsets, serializers
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.tokens import RefreshToken
from drf_spectacular.types import OpenApiTypes


from .models import *
from .serializers import *

# Paramètre de path réutilisable
ID_PATH_PARAM = OpenApiParameter(
    name="id",
    type=OpenApiTypes.INT,          # plus explicite
    location=OpenApiParameter.PATH,
    description="Identifiant numérique de la ressource",
)

# VIEWSET DE BASE COMPATIBLE AVEC DRF-SPECTACULAR
class DocumentedViewSet(viewsets.ViewSet):

    serializer_class = None

    def get_serializer_class(self):
        return self.serializer_class

    def get_serializer_context(self):
        return {
            "request": self.request,
            "format": self.format_kwarg,
            "view": self,
        }

    def get_serializer(self, *args, **kwargs):
        serializer_class = self.get_serializer_class()

        if serializer_class is None:
            raise AssertionError(f"{self.__class__.__name__} doit définir serializer_class.")

        kwargs.setdefault("context", self.get_serializer_context())

        return serializer_class(*args, **kwargs)


# FONCTIONS DE RÉPONSE JSON
def success_response(data=None, message="Opération réussie", status_code=status.HTTP_200_OK):
    return Response(
        {
            "success": True,
            "message": message,
            "data": data
        },
        status=status_code
    )


def error_response(message="Une erreur est survenue", status_code=status.HTTP_400_BAD_REQUEST):
    return Response(
        {
            "success": False,
            "message": message,
            "data": None
        },
        status=status_code
    )

def validation_error_response(serializer):
    return error_response(
        message=str(serializer.errors),
        status_code=status.HTTP_400_BAD_REQUEST
    )


# FONCTIONS DE SÉCURITÉ MULTI-TENANT
def get_business_for_user(user, business_id):
    if not business_id:
        raise ValidationError(
            {"business_id": "Le paramètre business_id est obligatoire."}
        )

    business = get_object_or_404(Business, pk=business_id)
    is_owner = business.owner_id == user.id
    is_active_member = BusinessMembership.objects.filter(user=user, business=business, status="active").exists()

    if not is_owner and not is_active_member:
        raise PermissionDenied("Vous n'avez pas accès à cette entreprise.")

    return business


def require_business_owner(user, business):
    if business.owner_id != user.id:
        raise PermissionDenied(
            "Seul le propriétaire peut effectuer cette opération."
        )


def get_request_business(request):
    business_id = (
        request.query_params.get("business_id")
        or request.data.get("business_id")
    )
    return get_business_for_user(request.user, business_id)

# AUTHENTIFICATION JWT
class CustomTokenObtainPairView(TokenObtainPairView):
    # Login → retourne access + refresh + infos utilisateur
    
    serializer_class = CustomTokenObtainPairSerializer

@extend_schema(
    request=UserSerializer,
    responses={
        200: APIResponseSerializer,
        400: APIResponseSerializer,
    },
    tags=["Authentification"]
)
class RegisterView(APIView):
    # Inscription (compte personnel ou organisationnel)
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = UserSerializer(data=request.data, context={"request": request})
        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            user = serializer.save()
            # TODO: envoyer l'e-mail de vérification ici
            # send_verification_email(user)

        refresh = RefreshToken.for_user(user)

        return success_response(
            {
                "user": UserSerializer(user).data,
                "access": str(refresh.access_token),
                "refresh": str(refresh),
            },
            "Compte créé avec succès. Vérifiez votre e-mail.",
            status.HTTP_201_CREATED
        )

@extend_schema(
    request=LogoutRequestSerializer,
    responses={
        200: APIResponseSerializer,
        400: APIResponseSerializer,
    },
    tags=["Authentification"]
)
class LogoutView(APIView):
    # Déconnexion = blacklist du refresh token
    permission_classes = [IsAuthenticated]

    def post(self, request):
        try:
            refresh_token = request.data.get("refresh")
            if not refresh_token:
                return error_response("Le refresh token est obligatoire.")

            token = RefreshToken(refresh_token)
            token.blacklist()

            return success_response(None, "Déconnexion réussie.")
        except Exception:
            return error_response("Token invalide ou déjà révoqué.")

@extend_schema(
    request=ChangePasswordRequestSerializer,
    responses={
        200: APIResponseSerializer,
        400: APIResponseSerializer,
    },
    tags=["Authentification"]
)
class ChangePasswordView(APIView):
    #Changement de mot de passe (utilisateur connecté)
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        old_password = request.data.get("old_password")
        new_password = request.data.get("new_password")

        if not old_password or not new_password:
            return error_response("Ancien et nouveau mot de passe obligatoires.")

        if not user.check_password(old_password):
            return error_response("Ancien mot de passe incorrect.")

        if len(new_password) < 8:
            return error_response("Le nouveau mot de passe doit contenir au moins 8 caractères.")

        user.set_password(new_password)
        user.save()

        return success_response(None, "Mot de passe modifié avec succès.")


# ============================================================
# UTILISATEURS
# ============================================================
@extend_schema(
    parameters=[
        OpenApiParameter(name="id", type=int, location=OpenApiParameter.PATH, description="Identifiant de l'utilisateur")
    ]
)
class UserViewSet(DocumentedViewSet):
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated]

    def list(self, request):
        if not request.user.is_staff:
            return error_response(
                "Vous n'êtes pas autorisé à consulter les utilisateurs.",
                status.HTTP_403_FORBIDDEN
            )

        users = User.objects.all().order_by("-created_at")
        serializer = UserSerializer(users, many=True)

        return success_response(
            serializer.data,
            "Liste des utilisateurs récupérée."
        )
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        if not request.user.is_staff and str(request.user.pk) != str(pk):
            return error_response(
                "Vous ne pouvez consulter que votre propre profil.",
                status.HTTP_403_FORBIDDEN
            )

        user = get_object_or_404(User, pk=pk)
        serializer = UserSerializer(user)

        return success_response(
            serializer.data,
            "Profil récupéré avec succès."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        if not request.user.is_staff and str(request.user.pk) != str(pk):
            return error_response(
                "Vous ne pouvez modifier que votre propre profil.",
                status.HTTP_403_FORBIDDEN
            )

        user = get_object_or_404(User, pk=pk)

        serializer = UserSerializer(
            user,
            data=request.data,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Profil mis à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        if not request.user.is_staff and str(request.user.pk) != str(pk):
            return error_response(
                "Vous ne pouvez modifier que votre propre profil.",
                status.HTTP_403_FORBIDDEN
            )

        user = get_object_or_404(User, pk=pk)

        serializer = UserSerializer(
            user,
            data=request.data,
            partial=True,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Profil mis à jour."
        )

    @action(detail=False, methods=["get"], url_path="me")
    def me(self, request):
        serializer = UserSerializer(request.user)

        return success_response(
            serializer.data,
            "Profil de l'utilisateur connecté."
        )


# ============================================================
# ORGANISATIONS
# ============================================================

class OrganizationViewSet(DocumentedViewSet):
    serializer_class = OrganizationSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self, user):
        # Protection contre AnonymousUser
        if not user or not user.is_authenticated:
            return Organization.objects.none()

        return Organization.objects.filter(
            legal_representative=user
        ).order_by("-created_at")    

    def list(self, request):
        organizations = self.get_queryset(request.user)
        serializer = OrganizationSerializer(
            organizations,
            many=True
        )

        return success_response(
            serializer.data,
            "Liste des organisations récupérée."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        organization = get_object_or_404(
            self.get_queryset(request.user),
            pk=pk
        )

        serializer = OrganizationSerializer(organization)

        return success_response(
            serializer.data,
            "Organisation récupérée."
        )

    def create(self, request):
        serializer = OrganizationSerializer(
            data=request.data,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            organization = serializer.save()

        return success_response(
            OrganizationSerializer(organization).data,
            "Organisation créée avec succès.",
            status.HTTP_201_CREATED
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        organization = get_object_or_404(
            self.get_queryset(request.user),
            pk=pk
        )

        serializer = OrganizationSerializer(
            organization,
            data=request.data,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Organisation mise à jour."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        organization = get_object_or_404(
            self.get_queryset(request.user),
            pk=pk
        )

        serializer = OrganizationSerializer(
            organization,
            data=request.data,
            partial=True,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Organisation mise à jour."
        )


# ============================================================
# CATÉGORIES D'ENTREPRISES
# ============================================================
class BusinessCategoryViewSet(DocumentedViewSet):
    serializer_class = BusinessCategorySerializer
    permission_classes = [IsAuthenticated]
    

    def list(self, request):
        categories = BusinessCategory.objects.all().order_by("name")
        serializer = BusinessCategorySerializer(
            categories,
            many=True
        )

        return success_response(
            serializer.data,
            "Catégories récupérées."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        category = get_object_or_404(
            BusinessCategory,
            pk=pk
        )

        serializer = BusinessCategorySerializer(category)

        return success_response(
            serializer.data,
            "Catégorie récupérée."
        )


# ============================================================
# ENTREPRISES / PME
# ============================================================
class BusinessViewSet(DocumentedViewSet):
    serializer_class = BusinessSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self, user):
        if not user or not user.is_authenticated:
            return Business.objects.none()

        owned_ids = Business.objects.filter(
            owner=user
        ).values_list("id", flat=True)

        member_ids = BusinessMembership.objects.filter(
            user=user,
            status="active"
        ).values_list("business_id", flat=True)

        return Business.objects.filter(
            id__in=list(owned_ids) + list(member_ids)
        ).distinct().order_by("-created_at")

    def list(self, request):
        businesses = self.get_queryset(request.user)
        serializer = BusinessSerializer(
            businesses,
            many=True
        )

        return success_response(
            serializer.data,
            "Liste des PME récupérée."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = get_object_or_404(
            self.get_queryset(request.user),
            pk=pk
        )

        serializer = BusinessSerializer(business)

        return success_response(
            serializer.data,
            "PME récupérée."
        )

    def create(self, request):
        serializer = BusinessSerializer(
            data=request.data,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            business = serializer.save()

        return success_response(
            BusinessSerializer(business).data,
            "PME créée avec succès.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        business = get_object_or_404(
            Business,
            pk=pk,
            owner=request.user
        )

        serializer = BusinessSerializer(
            business,
            data=request.data,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "PME mise à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        business = get_object_or_404(
            Business,
            pk=pk,
            owner=request.user
        )

        serializer = BusinessSerializer(
            business,
            data=request.data,
            partial=True,
            context={"request": request}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "PME mise à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = get_object_or_404(
            Business,
            pk=pk,
            owner=request.user
        )

        business.status = "inactive"
        business.save(update_fields=["status"])

        return success_response(
            None,
            "PME désactivée."
        )

    @action(detail=False, methods=["get"], url_path="my-businesses")
    def my_businesses(self, request):
        businesses = self.get_queryset(request.user)

        serializer = BusinessSerializer(
            businesses,
            many=True
        )

        return success_response(
            serializer.data,
            "Vos PME ont été récupérées."
        )
    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="reactivate")
    def reactivate(self, request, pk=None):
        business = get_object_or_404(
            Business,
            pk=pk,
            owner=request.user
        )

        business.status = "active"
        business.save(update_fields=["status"])

        return success_response(
            BusinessSerializer(business).data,
            "PME réactivée."
        )


# ============================================================
# RÔLES
# ============================================================
class RoleViewSet(DocumentedViewSet):
    serializer_class = RoleSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def get_queryset(self, business):
        return Role.objects.filter(
            business=business
        ).order_by("name")

    def list(self, request):
        business = self.get_business(request)
        roles = self.get_queryset(business)

        serializer = RoleSerializer(
            roles,
            many=True,
            context={"request": request, "business": business}
        )

        return success_response(
            serializer.data,
            "Rôles récupérés."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)

        role = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        serializer = RoleSerializer(
            role,
            context={"request": request, "business": business}
        )

        return success_response(
            serializer.data,
            "Rôle récupéré."
        )

    def create(self, request):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        serializer = RoleSerializer(
            data=request.data,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            role = serializer.save()

        return success_response(
            RoleSerializer(role).data,
            "Rôle créé.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        role = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        if role.is_system:
            return error_response(
                "Un rôle système ne peut pas être modifié.",
                status.HTTP_403_FORBIDDEN
            )

        serializer = RoleSerializer(
            role,
            data=request.data,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Rôle mis à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        role = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        if role.is_system:
            return error_response(
                "Un rôle système ne peut pas être modifié.",
                status.HTTP_403_FORBIDDEN
            )

        serializer = RoleSerializer(
            role,
            data=request.data,
            partial=True,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Rôle mis à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        role = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        if role.is_system:
            return error_response(
                "Un rôle système ne peut pas être supprimé.",
                status.HTTP_403_FORBIDDEN
            )

        if BusinessMembership.objects.filter(role=role).exists():
            return error_response(
                "Ce rôle est encore attribué à des membres.",
                status.HTTP_400_BAD_REQUEST
            )

        role.delete()

        return success_response(
            None,
            "Rôle supprimé."
        )


# PERMISSIONS
class PermissionViewSet(DocumentedViewSet):
    serializer_class = PermissionSerializer 
    permission_classes = [IsAuthenticated]

    def list(self, request):
        permissions = Permission.objects.all().order_by("module", "name")
        serializer = PermissionSerializer(permissions, many=True)

        return success_response(serializer.data, "Permissions récupérées.")

    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        permission = get_object_or_404(
            Permission,
            pk=pk
        )

        serializer = PermissionSerializer(permission)

        return success_response(
            serializer.data,
            "Permission récupérée."
        )


# ============================================================
# ASSOCIATION RÔLES / PERMISSIONS
# ============================================================
class RolePermissionViewSet(DocumentedViewSet):
    serializer_class = RolePermissionSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def get_queryset(self, business):
        return RolePermission.objects.filter(
            role__business=business
        ).select_related(
            "role", "permission"
        )

    def list(self, request):
        business = self.get_business(request)
        associations = self.get_queryset(business)

        serializer = RolePermissionSerializer(
            associations,
            many=True,
            context={"request": request, "business": business}
        )

        return success_response(
            serializer.data,
            "Associations récupérées."
        )
     
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)

        association = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        serializer = RolePermissionSerializer(association)

        return success_response(
            serializer.data,
            "Association récupérée."
        )

    def create(self, request):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        serializer = RolePermissionSerializer(
            data=request.data,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            association = serializer.save()

        return success_response(
            RolePermissionSerializer(association).data,
            "Permission attribuée au rôle.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        association = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        association.delete()

        return success_response(
            None,
            "Permission retirée du rôle."
        )


# ============================================================
# MEMBRES DES PME
# ============================================================
class BusinessMembershipViewSet(DocumentedViewSet):
    serializer_class = BusinessMembershipSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def get_queryset(self, business):
        return BusinessMembership.objects.filter(
            business=business
        ).select_related(
            "user", "business", "role"
        ).order_by("-invited_at")

    def list(self, request):
        business = self.get_business(request)
        memberships = self.get_queryset(business)

        serializer = BusinessMembershipSerializer(
            memberships,
            many=True,
            context={"request": request, "business": business}
        )

        return success_response(
            serializer.data,
            "Membres récupérés."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)

        membership = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        serializer = BusinessMembershipSerializer(
            membership,
            context={"request": request, "business": business}
        )

        return success_response(
            serializer.data,
            "Membre récupéré."
        )

    def create(self, request):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        serializer = BusinessMembershipSerializer(
            data=request.data,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            membership = serializer.save()

        return success_response(
            BusinessMembershipSerializer(membership).data,
            "Membre ajouté à la PME.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        membership = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        serializer = BusinessMembershipSerializer(
            membership,
            data=request.data,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Membre mis à jour."
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        membership = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        serializer = BusinessMembershipSerializer(
            membership,
            data=request.data,
            partial=True,
            context={"request": request, "business": business}
        )

        if not serializer.is_valid():
            return validation_error_response(serializer)

        serializer.save()

        return success_response(
            serializer.data,
            "Membre mis à jour."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="activate")
    def activate(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        membership = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        membership.status = "active"
        membership.activated_at = timezone.now()
        membership.save(
            update_fields=["status", "activated_at"]
        )

        return success_response(
            BusinessMembershipSerializer(membership).data,
            "Membre activé."
        )

    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="deactivate")
    def deactivate(self, request, pk=None):
        business = self.get_business(request)
        require_business_owner(request.user, business)

        membership = get_object_or_404(
            self.get_queryset(business),
            pk=pk
        )

        membership.status = "inactive"
        membership.save(update_fields=["status"])

        return success_response(
            BusinessMembershipSerializer(membership).data,
            "Membre désactivé."
        )


# ============================================================
# PRODUITS / CATÉGORIES / UNITÉS
# ============================================================
class ProductCategoryViewSet(DocumentedViewSet):
    serializer_class = ProductCategorySerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = ProductCategory.objects.filter(business=business).order_by("name")
        serializer = ProductCategorySerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Catégories de produits récupérées.")

    def create(self, request):
        business = self.get_business(request)
        serializer = ProductCategorySerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        cat = serializer.save()
        return success_response(ProductCategorySerializer(cat).data, "Catégorie créée.", status.HTTP_201_CREATED)

    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = self.get_business(request)
        cat = get_object_or_404(ProductCategory, pk=pk, business=business)
        cat.delete()
        return success_response(None, "Catégorie supprimée.")


class UnitOfMeasureViewSet(DocumentedViewSet):
    serializer_class = UnitOfMeasureSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = UnitOfMeasure.objects.filter(business=business).order_by("name")
        serializer = UnitOfMeasureSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Unités récupérées.")

    def create(self, request):
        business = self.get_business(request)
        serializer = UnitOfMeasureSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        unit = serializer.save()
        return success_response(UnitOfMeasureSerializer(unit).data, "Unité créée.", status.HTTP_201_CREATED)


class ProductViewSet(DocumentedViewSet):
    serializer_class = ProductSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Product.objects.filter(business=business).select_related("category", "unit").order_by("name")
        serializer = ProductSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Produits récupérés.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)
        product = get_object_or_404(Product, pk=pk, business=business)
        serializer = ProductSerializer(product, context={"request": request, "business": business})
        return success_response(serializer.data, "Produit récupéré.")

    def create(self, request):
        business = self.get_business(request)
        serializer = ProductSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        with transaction.atomic():
            product = serializer.save()
        return success_response(ProductSerializer(product).data, "Produit créé.", status.HTTP_201_CREATED)
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        business = self.get_business(request)
        product = get_object_or_404(Product, pk=pk, business=business)
        serializer = ProductSerializer(product, data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        serializer.save()
        return success_response(serializer.data, "Produit mis à jour.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def partial_update(self, request, pk=None):
        business = self.get_business(request)
        product = get_object_or_404(Product, pk=pk, business=business)
        serializer = ProductSerializer(product, data=request.data, partial=True, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        serializer.save()
        return success_response(serializer.data, "Produit mis à jour.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = self.get_business(request)
        product = get_object_or_404(Product, pk=pk, business=business)
        product.is_active = False
        product.save(update_fields=["is_active"])
        return success_response(None, "Produit désactivé.")


# ============================================================
# DÉPÔTS ET STOCKS
# ============================================================
class WarehouseViewSet(DocumentedViewSet):
    serializer_class = WarehouseSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Warehouse.objects.filter(business=business).order_by("-is_default", "name")
        serializer = WarehouseSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Dépôts récupérés.")

    def create(self, request):
        business = self.get_business(request)
        serializer = WarehouseSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        warehouse = serializer.save()
        return success_response(WarehouseSerializer(warehouse).data, "Dépôt créé.", status.HTTP_201_CREATED)


class StockBalanceViewSet(DocumentedViewSet):
    serializer_class = StockBalanceSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = StockBalance.objects.filter(
            product__business=business
        ).select_related("product", "warehouse").order_by("product__name")
        serializer = StockBalanceSerializer(qs, many=True)
        return success_response(serializer.data, "Soldes de stock récupérés.")

class StockMovementViewSet(DocumentedViewSet):
    serializer_class = StockMovementSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = StockMovement.objects.filter(business=business).select_related(
            "product", "warehouse", "created_by"
        ).order_by("-created_at")[:200]
        serializer = StockMovementSerializer(qs, many=True)
        return success_response(serializer.data, "Mouvements de stock récupérés.")


# ============================================================
# PARTENAIRES
# ============================================================

class PartnerViewSet(DocumentedViewSet):
    serializer_class = PartnerSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        partner_type = request.query_params.get("type")
        qs = Partner.objects.filter(business=business, is_active=True)
        if partner_type:
            qs = qs.filter(type__in=[partner_type, "both"])
        qs = qs.order_by("name")
        serializer = PartnerSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Partenaires récupérés.")

    def create(self, request):
        business = self.get_business(request)
        serializer = PartnerSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        partner = serializer.save()
        return success_response(PartnerSerializer(partner).data, "Partenaire créé.", status.HTTP_201_CREATED)
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def update(self, request, pk=None):
        business = self.get_business(request)
        partner = get_object_or_404(Partner, pk=pk, business=business)
        serializer = PartnerSerializer(partner, data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        serializer.save()
        return success_response(serializer.data, "Partenaire mis à jour.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def destroy(self, request, pk=None):
        business = self.get_business(request)
        partner = get_object_or_404(Partner, pk=pk, business=business)
        partner.is_active = False
        partner.save(update_fields=["is_active"])
        return success_response(None, "Partenaire désactivé.")


# ============================================================
# VENTES
# ============================================================
class SaleViewSet(DocumentedViewSet):
    serializer_class = SaleSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Sale.objects.filter(business=business).select_related(
            "customer", "seller"
        ).prefetch_related("items").order_by("-sale_date")[:100]
        serializer = SaleSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Ventes récupérées.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)
        sale = get_object_or_404(
            Sale.objects.select_related("customer", "seller").prefetch_related("items"),
            pk=pk, business=business
        )
        serializer = SaleSerializer(sale, context={"request": request, "business": business})
        return success_response(serializer.data, "Vente récupérée.")

    def create(self, request):
        business = self.get_business(request)
        serializer = SaleSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        with transaction.atomic():
            sale = serializer.save()
        return success_response(
            SaleSerializer(sale).data,
            "Vente enregistrée.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="cancel")
    def cancel(self, request, pk=None):
        business = self.get_business(request)
        sale = get_object_or_404(Sale, pk=pk, business=business)

        if sale.status == "cancelled":
            return error_response("Cette vente est déjà annulée.")

        with transaction.atomic():
            sale.status = "cancelled"
            sale.save(update_fields=["status"])

            default_warehouse = Warehouse.objects.filter(business=business, is_default=True).first()
            if default_warehouse:
                for item in sale.items.all():
                    StockMovement.objects.create(
                        business=business,
                        product=item.product,
                        warehouse=default_warehouse,
                        type="in",
                        quantity=item.quantity,
                        unit_cost=item.unit_cost,
                        reference_type="sale_cancel",
                        reference_id=sale.id,
                        created_by=request.user,
                    )
                    balance, _ = StockBalance.objects.get_or_create(
                        product=item.product,
                        warehouse=default_warehouse,
                        defaults={"quantity": Decimal("0.000")},
                    )
                    balance.quantity += item.quantity
                    balance.save()

            AuditLog.objects.create(
                business=business,
                user=request.user,
                action="cancel_sale",
                entity_type="Sale",
                entity_id=sale.id,
                old_values={"status": "confirmed"},
                new_values={"status": "cancelled"},
            )

        return success_response(SaleSerializer(sale).data, "Vente annulée.")


# ============================================================
# PAIEMENTS
# ============================================================

class PaymentViewSet(DocumentedViewSet):
    serializer_class = PaymentSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Payment.objects.filter(business=business).order_by("-payment_date")[:100]
        serializer = PaymentSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Paiements récupérés.")

    def create(self, request):
        business = self.get_business(request)
        serializer = PaymentSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)

        with transaction.atomic():
            payment = serializer.save()

            if payment.related_document_type == "sale":
                sale = get_object_or_404(Sale, pk=payment.related_document_id, business=business)
                sale.paid_amount += payment.amount
                sale.save(update_fields=["paid_amount"])
            elif payment.related_document_type == "purchase":
                purchase = get_object_or_404(Purchase, pk=payment.related_document_id, business=business)
                purchase.paid_amount += payment.amount
                purchase.save(update_fields=["paid_amount"])

        return success_response(
            PaymentSerializer(payment).data,
            "Paiement enregistré.",
            status.HTTP_201_CREATED
        )


# ============================================================
# ACHATS
# ============================================================

class PurchaseViewSet(DocumentedViewSet):
    serializer_class = PurchaseSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Purchase.objects.filter(business=business).select_related("supplier").prefetch_related("items").order_by("-order_date")[:100]
        serializer = PurchaseSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Achats récupérés.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    def retrieve(self, request, pk=None):
        business = self.get_business(request)
        purchase = get_object_or_404(
            Purchase.objects.select_related("supplier").prefetch_related("items"),
            pk=pk, business=business
        )
        serializer = PurchaseSerializer(purchase, context={"request": request, "business": business})
        return success_response(serializer.data, "Achat récupéré.")

    def create(self, request):
        business = self.get_business(request)
        serializer = PurchaseSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        with transaction.atomic():
            purchase = serializer.save()
        return success_response(
            PurchaseSerializer(purchase).data,
            "Commande d'achat créée.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="receive")
    def receive(self, request, pk=None):
        business = self.get_business(request)
        purchase = get_object_or_404(Purchase, pk=pk, business=business)

        if purchase.status in ["received", "cancelled"]:
            return error_response("Cette commande ne peut plus être réceptionnée.")

        items_data = request.data.get("items", [])
        if not items_data:
            return error_response("Les quantités reçues sont obligatoires.")

        with transaction.atomic():
            total_received = Decimal("0.000")
            total_ordered = Decimal("0.000")

            for item_payload in items_data:
                item = get_object_or_404(PurchaseItem, pk=item_payload["id"], purchase=purchase)
                qty_received = Decimal(str(item_payload.get("quantity_received", 0)))
                item.quantity_received = qty_received
                item.save(update_fields=["quantity_received"])
                total_received += qty_received
                total_ordered += item.quantity_ordered

            if total_received >= total_ordered:
                purchase.status = "received"
            else:
                purchase.status = "partially_received"
            purchase.save(update_fields=["status"])

        return success_response(
            PurchaseSerializer(purchase).data,
            "Réception enregistrée."
        )


# ============================================================
# DÉPENSES
# ============================================================
class ExpenseCategoryViewSet(DocumentedViewSet):
    serializer_class = ExpenseCategorySerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = ExpenseCategory.objects.filter(business=business).order_by("name")
        serializer = ExpenseCategorySerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Catégories de dépenses récupérées.")

    def create(self, request):
        business = self.get_business(request)
        serializer = ExpenseCategorySerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        cat = serializer.save()
        return success_response(ExpenseCategorySerializer(cat).data, "Catégorie créée.", status.HTTP_201_CREATED)


class ExpenseViewSet(DocumentedViewSet):
    serializer_class = ExpenseSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = Expense.objects.filter(business=business).select_related("category", "created_by").order_by("-expense_date")[:100]
        serializer = ExpenseSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Dépenses récupérées.")

    def create(self, request):
        business = self.get_business(request)
        serializer = ExpenseSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        with transaction.atomic():
            expense = serializer.save()
        return success_response(
            ExpenseSerializer(expense).data,
            "Dépense enregistrée.",
            status.HTTP_201_CREATED
        )
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="validate")
    def validate_expense(self, request, pk=None):
        business = self.get_business(request)
        expense = get_object_or_404(Expense, pk=pk, business=business)
        if expense.status != "pending":
            return error_response("Cette dépense a déjà été traitée.")
        expense.status = "validated"
        expense.validated_by = request.user
        expense.save(update_fields=["status", "validated_by"])
        return success_response(ExpenseSerializer(expense).data, "Dépense validée.")


# ============================================================
# CAISSE
# ============================================================

class CashAccountViewSet(DocumentedViewSet):
    serializer_class = CashAccountSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = CashAccount.objects.filter(business=business, is_active=True)
        serializer = CashAccountSerializer(qs, many=True, context={"request": request, "business": business})
        return success_response(serializer.data, "Comptes de caisse récupérés.")

    def create(self, request):
        business = self.get_business(request)
        serializer = CashAccountSerializer(data=request.data, context={"request": request, "business": business})
        if not serializer.is_valid():
            return validation_error_response(serializer)
        account = serializer.save()
        return success_response(CashAccountSerializer(account).data, "Compte créé.", status.HTTP_201_CREATED)


# ============================================================
# AUDIT & NOTIFICATIONS
# ============================================================
class AuditLogViewSet(DocumentedViewSet):
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated]

    def get_business(self, request):
        return get_request_business(request)

    def list(self, request):
        business = self.get_business(request)
        qs = AuditLog.objects.filter(business=business).select_related("user").order_by("-created_at")[:200]

        user_id = request.query_params.get("user_id")
        entity_type = request.query_params.get("entity_type")
        if user_id:
            qs = qs.filter(user_id=user_id)
        if entity_type:
            qs = qs.filter(entity_type=entity_type)

        serializer = AuditLogSerializer(qs, many=True)
        return success_response(serializer.data, "Journal d'audit récupéré.")


class NotificationViewSet(DocumentedViewSet):
    serializer_class = NotificationSerializer
    permission_classes = [IsAuthenticated]

    def list(self, request):
        business_id = request.query_params.get("business_id")
        qs = Notification.objects.filter(recipient=request.user).order_by("-created_at")[:50]
        if business_id:
            qs = qs.filter(business_id=business_id)
        serializer = NotificationSerializer(qs, many=True)
        return success_response(serializer.data, "Notifications récupérées.")
    
    @extend_schema(parameters=[ID_PATH_PARAM])
    @action(detail=True, methods=["post"], url_path="mark-read")
    def mark_read(self, request, pk=None):
        notif = get_object_or_404(Notification, pk=pk, recipient=request.user)
        notif.is_read = True
        notif.save(update_fields=["is_read"])
        return success_response(NotificationSerializer(notif).data, "Notification marquée comme lue.")
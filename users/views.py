from django.shortcuts import render

# Create your views here.
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response


@api_view(['POST'])
@permission_classes([AllowAny])  # Allow unauthenticated users to register
def register_user(request):
    """
    Register a new user.
    Expects: { "username": "...", "password1": "...", "password2": "..." }
    Returns: success message or form errors.
    """
    form = UserCreationForm(data=request.data)
    if form.is_valid():
        user = form.save()
        login(request, user)  # Log in immediately after registration
        return Response(
            {"message": "User registered and logged in successfully."},
            status=status.HTTP_201_CREATED
        )
    else:
        return Response(
            {"errors": form.errors.get_json_data()},  # Clean error format
            status=status.HTTP_400_BAD_REQUEST
        )

@api_view(['POST'])
@permission_classes([AllowAny])
def login_user(request):
    """
    Log in a user.
    Expects: { "username": "...", "password": "..." }
    Sets session cookie automatically.
    """
    username = request.data.get('username')
    password = request.data.get('password')

    if not username or not password:
        return Response(
            {"error": "Username and password are required."},
            status=status.HTTP_400_BAD_REQUEST
        )

    user = authenticate(request, username=username, password=password)
    if user is not None:
        login(request, user)
        return Response({"message": "Login successful."})
    else:
        return Response(
            {"error": "Invalid username or password."},
            status=status.HTTP_401_UNAUTHORIZED
        )

@api_view(['POST'])
def logout_user(request):
    """
    Log out the current user.
    Requires authentication (default DRF permission).
    """
    logout(request)
    return Response({"message": "Logged out successfully."})
from fastapi import APIRouter, HTTPException

from database import supabase
from models.user_models import LoginRequest, TokenResponse
from security import create_access_token, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest):
    
    normalized_email = request.email.strip().lower()

    
    try:
        response = (
            supabase
            .table("users")
            .select("id, email, password_hash, is_active")
            .eq("email", normalized_email)
            .maybe_single()
            .execute()
        )
    except Exception as e:
        print(f"Database query error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")

    user = response.data

    
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
        )

    
    if not verify_password(request.password, user["password_hash"]):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
        )

    
    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="User account is inactive",
        )

    
    try:
        token = create_access_token(user_id=user["id"])
    except Exception as e:
        print(f"Token generation error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")

    
    return TokenResponse(access_token=token, token_type="bearer")


from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import access_reviews
from app.db import get_db
from app.models import Employee
from app.schemas import AccessReviewCampaignCreate, AccessReviewCampaignOut, AccessReviewDecision
from app.security import get_current_user

router = APIRouter(prefix="/access-review-campaigns", tags=["access reviews"])


@router.get("", response_model=list[AccessReviewCampaignOut])
def list_access_review_campaigns(
    status_filter: str | None = None,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[AccessReviewCampaignOut]:
    return access_reviews.list_campaigns(db, current_user, status_filter)


@router.post("", response_model=AccessReviewCampaignOut)
def create_access_review_campaign(
    payload: AccessReviewCampaignCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessReviewCampaignOut:
    campaign = access_reviews.create_campaign(db, payload, current_user)
    db.commit()
    return access_reviews.campaign_to_out(
        access_reviews.get_campaign_or_404(db, campaign.id, current_user),
        current_user,
    )


@router.post("/{campaign_id}/activate", response_model=AccessReviewCampaignOut)
def activate_access_review_campaign(
    campaign_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessReviewCampaignOut:
    campaign = access_reviews.activate_campaign(db, campaign_id, current_user)
    db.commit()
    return access_reviews.campaign_to_out(
        access_reviews.get_campaign_or_404(db, campaign.id, current_user),
        current_user,
    )


@router.post("/{campaign_id}/items/{item_id}/decision", response_model=AccessReviewCampaignOut)
def decide_access_review_item(
    campaign_id: str,
    item_id: str,
    payload: AccessReviewDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessReviewCampaignOut:
    campaign = access_reviews.decide_item(db, campaign_id, item_id, payload, current_user)
    db.commit()
    return access_reviews.campaign_to_out(
        access_reviews.get_campaign_or_404(db, campaign.id, current_user),
        current_user,
    )


@router.post("/{campaign_id}/complete", response_model=AccessReviewCampaignOut)
def complete_access_review_campaign(
    campaign_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessReviewCampaignOut:
    campaign = access_reviews.complete_campaign(db, campaign_id, current_user)
    db.commit()
    return access_reviews.campaign_to_out(
        access_reviews.get_campaign_or_404(db, campaign.id, current_user),
        current_user,
    )


@router.post("/{campaign_id}/cancel", response_model=AccessReviewCampaignOut)
def cancel_access_review_campaign(
    campaign_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessReviewCampaignOut:
    campaign = access_reviews.cancel_campaign(db, campaign_id, current_user)
    db.commit()
    return access_reviews.campaign_to_out(
        access_reviews.get_campaign_or_404(db, campaign.id, current_user),
        current_user,
    )

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed
from wtforms import StringField, PasswordField, SubmitField, SelectField, TextAreaField, DateField, BooleanField
from wtforms.validators import DataRequired, Length, Optional, EqualTo

class SetupAdminForm(FlaskForm):
    username = StringField('Admin Username', validators=[DataRequired(), Length(min=2, max=64)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6, max=128)])
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(), 
        EqualTo('password', message='Passwords must match.')
    ])
    submit = SubmitField('Initialize Admin Account')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=64)])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Sign In')

class ImportReportForm(FlaskForm):
    report_file = FileField('Select Report File (.csv or .xml)', validators=[
        DataRequired(),
        FileAllowed(['csv', 'xml'], 'Only .csv and .xml report files are allowed.')
    ])
    report_type = SelectField('Report Format', choices=[
        ('angry_ip', 'Angry IP Scanner (.csv)'),
        ('nmap_xml', 'Nmap XML Report (.xml)'),
        ('openvas_xml', 'Greenbone / OpenVAS XML Report (.xml)')
    ], validators=[DataRequired()])
    submit = SubmitField('Upload and Parse Report')

class NmapScanForm(FlaskForm):
    target_range = StringField('Private IPv4 Target / CIDR (Max /24)', validators=[
        DataRequired(), 
        Length(min=7, max=64)
    ], render_kw={"placeholder": "e.g. 192.168.1.0/24 or 10.0.0.5"})
    
    scan_preset = SelectField('Scan Preset', choices=[
        ('ping', 'Host Discovery Ping Scan (nmap -sn) - Default & Safest'),
        ('tcp_connect', 'Limited TCP Connect Scan (nmap -sT -p 21,22,23,25,53,80,110,139,443,445,1433,3306,3389,8080)')
    ], validators=[DataRequired()])
    
    authorization_confirmed = BooleanField('I own this network or have explicit authorization to assess it.', validators=[
        DataRequired(message="You must confirm explicit authorization to proceed.")
    ])
    submit = SubmitField('Execute Local Scan')

class RemediationUpdateForm(FlaskForm):
    status_state = SelectField('Remediation Status', choices=[
        ('New', 'New'),
        ('Reviewing', 'Reviewing'),
        ('In Progress', 'In Progress'),
        ('Resolved', 'Resolved'),
        ('Accepted Risk', 'Accepted Risk'),
        ('False Positive', 'False Positive')
    ], validators=[DataRequired()])
    due_date = DateField('Target Due Date', format='%Y-%m-%d', validators=[Optional()])
    note_content = TextAreaField('Add Remediation Note / Action Taken', validators=[
        Optional(), 
        Length(max=2000)
    ])
    submit = SubmitField('Update Remediation Record')
